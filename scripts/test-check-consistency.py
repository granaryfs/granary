#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Exercise the advisory consistency report against small throwaway repositories."""

import io
import os
from pathlib import Path
import re
import runpy
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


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


# One copy of the scrub: the checker's own, which runs its git with it.
CONSISTENCY = runpy.run_path(str(CHECK))
scrubbed = CONSISTENCY["git_environment"]


class GitInputs(unittest.TestCase):
    def test_git_isolates_config_and_hooks_and_checks_exit_status(self):
        """Observe the Git process settings and refusal of a nonzero result."""
        command = CONSISTENCY["git"]
        with patch.dict(os.environ, GIT_CONFIG_GLOBAL="elsewhere", GIT_CONFIG_SYSTEM="elsewhere",
                        GIT_NO_REPLACE_OBJECTS="0", GIT_GRAFT_FILE="elsewhere"), \
             patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 7, b"", b"bad ref\n")) as run:
            with self.assertRaisesRegex(ValueError, "^git rev-parse failed: bad ref$"):
                command("rev-parse", "ref", cwd="fixture", env={"GIT_INDEX_FILE": "snapshot"}, data=b"")
        call = run.call_args
        self.assertEqual(call.args, (["git", "-c", "core.hooksPath=/dev/null", "rev-parse", "ref"],))
        self.assertEqual(call.kwargs["cwd"], "fixture")
        self.assertEqual(call.kwargs["input"], b"")
        self.assertTrue(call.kwargs["capture_output"])
        settings = call.kwargs["env"]
        self.assertEqual({key: settings[key] for key in
                          ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_NO_REPLACE_OBJECTS",
                           "GIT_GRAFT_FILE", "GIT_INDEX_FILE")},
                         {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
                          "GIT_NO_REPLACE_OBJECTS": "1", "GIT_GRAFT_FILE": os.devnull, "GIT_INDEX_FILE": "snapshot"})

    def test_raw_diff_requires_complete_header_path_pairs(self):
        """Keep Git paths as bytes and refuse partial or malformed records."""
        header = b":100644 100644 abcd 0123 M"
        diff_entries = CONSISTENCY["diff_entries"]
        for payload, expected in (
                (b"", []),
                (header + b"\0x\ny\0", [(b"100644", b"100644", b"M", b"x\ny")]),
                (header + b"\0x\0extra", "unreadable raw diff"),
                (header + b"\0", "unreadable raw diff"),
                (b"malformed\0x\0", "unreadable raw diff entry"),
                (header + b"\0\0", "unreadable raw diff entry")):
            with self.subTest(payload=payload):
                git = Mock(return_value=subprocess.CompletedProcess([], 0, payload, b""))
                with patch.dict(diff_entries.__globals__, git=git):
                    if isinstance(expected, str):
                        with self.assertRaisesRegex(ValueError, f"^{expected}$"):
                            diff_entries("base", "target", "fixture")
                    else:
                        self.assertEqual(diff_entries("base", "target", "fixture"), expected)
                git.assert_called_once_with("diff", "--raw", "-z", "--no-renames", "--no-ext-diff", "--no-textconv",
                                            "base", "target", "--", cwd="fixture")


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
        env = dict(scrubbed(), GIT_AUTHOR_NAME="Fixture", GIT_COMMITTER_NAME="Fixture",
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

    def report(self, base, head=None):
        """The outcome and report for two revisions, or for `base` and the working copy."""
        cwd = str(self.directory)
        with patch.dict(os.environ, scrubbed(), clear=True):
            report = CONSISTENCY["report"](base, head or CONSISTENCY["worktree_tree"](cwd), cwd)
        return CONSISTENCY["outcome"](report), report

    def compare(self, files):
        head = self.commit(files, "change")
        return self.report(self.base, head)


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
    def test_removing_a_quoted_trap_loses_the_last_caller(self):
        helper = "cleanup() {\n    echo done\n}\n"
        self.base = self.commit({"run.sh": helper + "trap 'cleanup' EXIT\n"}, "trap")
        _, report = self.compare({"run.sh": helper})
        self.assertEqual(report["lost_callers"], [{"item": "run.sh:1 function cleanup", "last_seen": ["run.sh"]}])

    def test_a_local_call_with_two_local_definitions_needs_review(self):
        status, report = self.compare({"src/other.rs": OTHER + "\nmod nested {\n    fn scale() {}\n}\n"})
        self.assertEqual(status, 1)
        self.assertIn("line 10 fn nested::scale", report["manual"][0]["reason"])

    def test_a_dictionary_key_is_not_a_caller(self):
        status, report = self.compare({"tools/tool.py": TOOL + "\ndef count():\n    pass\n"})
        self.assertEqual(status, 1)
        self.assertEqual([row["item"].split()[-1] for row in report["uncalled"]], ["count"])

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
    def test_imports_attributes_and_shebangs_outside_items_need_review(self):
        self.base = self.commit({"lib.rs": "#![forbid(unsafe_code)]\n"}, "inner attribute")
        status, report = self.compare({
            "lib.rs": "", "use.rs": "use super::x;\n", "public.rs": "pub use crate::x;\n",
            "local.rs": "pub(crate) use crate::{\n    a, b,\n};\n", "path.rs": "pub(in crate::m) use super::x;\n",
            "attr.rs": "#[cfg(test)]\nuse crate::y;\n", "run.rs": "#!/usr/bin/env rust-script\n",
            "run.py": "#!/usr/bin/env python3\n", "run.sh": "#!/bin/sh\n",
        })
        self.assertEqual(status, 1)
        rows = {r["path"]: r["reason"] for r in report["manual"]}
        self.assertEqual(set(rows), {r["path"] for r in report["paths"]})
        self.assertIn("1-3", rows["local.rs"])
        self.assertIn("1-2", rows["attr.rs"])
        self.assertIn("(base)", rows["lib.rs"])

    def test_a_mode_change_without_text_needs_review(self):
        self.git("update-index", "--chmod=+x", "tools/tool.py")
        self.git("commit", "-q", "-m", "executable")
        status, report = self.report(self.base, "HEAD")
        self.assertEqual(status, 1)
        self.assertEqual(report["manual"], [{"path": "tools/tool.py", "reason": "mode 100644 -> 100755"}])

    def test_unreadable_unchanged_files_are_summarised(self):
        self.base = self.commit({f"bad{i}.py": "def broken(:\n" for i in range(7)}, "broken")
        head = self.commit({"docs/guide.md": "# Guide\n"}, "guide only")
        status, report = self.report(self.base, head)
        self.assertEqual(status, 0)
        self.assertEqual(report["manual"], [])
        result = self.run_check("--base", self.base, "--head", head)
        self.assertTrue(result.stdout.startswith("Complete without findings.\n"))
        self.assertEqual(result.stdout.count("Unchanged files the parser could not read: 7"), 1)

    def test_a_change_the_parser_cannot_read_is_listed_for_manual_review(self):
        status, report = self.compare({
            "src/broken.rs": '#[test]\nfn half() {\n    assert_eq!("unterminated, 1);\n}\n',
            "src/unbalanced.rs": "fn half() -> u32 {\n    1\n",
            "tools/broken.py": "def half(:\n    return 1\n",
            "config/notes.toml": "key = 1\n",
            "assets/blob.bin": b"\x00\xff\x00",
        })
        self.assertEqual(status, 1)
        listed = {row["path"] for row in report["gaps"]}
        self.assertEqual(listed, {"src/broken.rs", "src/unbalanced.rs", "tools/broken.py", "config/notes.toml", "assets/blob.bin"})
        self.assertEqual({r["path"] for r in report["paths"]}, listed)

    def test_the_same_files_in_readable_form_need_no_manual_review(self):
        status, report = self.compare({
            "src/broken.rs": '#[test]\nfn half() {\n    assert_eq!("terminated", "terminated");\n}\n',
            "tools/broken.py": "def test_half():\n    assert 1\n",
        })
        self.assertEqual(report["manual"], [])
        self.assertFalse(report.get("gaps"))
        self.assertEqual(status, 0, report)

    def test_a_changed_line_outside_any_item_is_listed_for_manual_review(self):
        status, report = self.compare({"src/sum.rs": CHECKSUM + SCALE + "\nlet stray = 1;\n"})
        self.assertEqual(status, 1)
        self.assertEqual([(r["path"], r["reason"]) for r in report["manual"]],
                         [("src/sum.rs", "changed lines outside any recognised item: 16")])


class Outcomes(Fixture):
    def test_a_clean_change_exits_zero(self):
        head = self.commit({"src/sum.rs": CHECKSUM.replace("17;", "19;") + SCALE}, "tune")
        # Not in --head, so not in the report.
        self.write({"src/extra.rs": "fn stray() {}\n"})
        result = self.run_check("--base", self.base, "--head", head)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("edited fn checksum", result.stdout)
        self.assertEqual(result.stderr, "")

    def test_caller_counts_are_labelled_as_name_matches(self):
        self.write({"src/sum.rs": CHECKSUM.replace("17;", "19;") + SCALE})
        result = self.run_check("--base", "HEAD")
        self.assertIn("fn checksum: 1 name match", result.stdout)

    def test_an_unknown_revision_is_missing_evidence_not_a_clean_report(self):
        result = self.run_check("--base", "no-such-revision", "--head", "HEAD")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr.startswith("DID NOT FINISH: could not obtain evidence"))
        self.assertRegex(result.stderr, r"No comparison was verified\. Elapsed \d+\.\d+ seconds\.")

    def test_the_working_copy_includes_unstaged_and_new_files(self):
        self.write({"src/sum.rs": CHECKSUM + SCALE + DIGEST, "src/extra.rs": DIGEST.replace("digest", "again")})
        before = self.git("status", "--porcelain")
        status, report = self.report("HEAD")
        self.assertEqual(status, 1)
        copies = {r["item"].split(" ", 2)[-1] for r in report["copies"]}
        self.assertLessEqual({"digest", "again"}, copies, report["copies"])
        self.assertEqual(self.git("status", "--porcelain"), before)

    def test_a_same_sized_edit_in_the_second_of_the_last_commit_is_seen(self):
        self.git("config", "core.trustctime", "false")
        path, index, then = self.directory / "src/sum.rs", self.directory / ".git/index", (1_000_000_000, 1_000_000_000)
        os.utime(path, then)
        self.git("update-index", "--refresh")
        os.utime(index, then)
        path.write_text(CHECKSUM.replace("17;", "19;") + SCALE)
        os.utime(path, then)
        status, report = self.report("HEAD")
        self.assertEqual([r["path"] for r in report["paths"]], ["src/sum.rs"])


def items_of(report, path):
    return [(i["change"], i["kind"], i["name"], i["lines"], i["note"])
            for r in report["paths"] if r["path"] == path for i in r["items"]]


class RustReader(unittest.TestCase):
    """Text that only a real Rust lexer keeps apart from code."""

    def functions(self, text):
        """The functions the reader finds, and the comments and strings it sets aside."""
        items, tokens = CONSISTENCY["rust_items"]("src/lib.rs", text)
        return [i.name for i in items if i.kind == "fn"], [v for kind, v, _ in tokens if kind in {"comment", "string"}]

    def test_a_nested_comment_ends_at_its_own_close(self):
        for comment in ("/* one /* two */ fn hidden() { */", "/*/* fn hidden() { */*/", "/** \" /* ' */ } // */"):
            with self.subTest(comment=comment):
                self.assertEqual(self.functions(f"fn a() {{}}\n{comment}\nfn b() {{}}\n"), (["a", "b"], [comment]))
        with self.assertRaisesRegex(CONSISTENCY["Unreadable"], "unterminated block comment at line 2"):
            self.functions("fn a() {}\n/* one /* two */\nfn b() {}\n")

    def test_an_attribute_ends_at_its_outer_bracket(self):
        names, _ = self.functions("#[example([x], fn hidden() {})]\nfn visible() {}\n")
        self.assertEqual(names, ["visible"])

    def test_an_inner_attribute_does_not_belong_to_the_next_function(self):
        items, _ = CONSISTENCY["rust_items"]("lib.rs", "#![allow(dead_code)]\nfn spare() {}\n")
        self.assertEqual(items[0].start, 2)

    def test_a_rust_shebang_does_not_swallow_the_next_function(self):
        names, _ = self.functions("#!/usr/bin/env rust-script\nfn spare() {}\n")
        self.assertEqual(names, ["spare"])

    def test_a_bound_inside_generics_is_not_a_trait_impl(self):
        items, _ = CONSISTENCY["rust_items"]("lib.rs", "impl<F: for<'a> Fn(&'a u8)> Bar<F> {\n    fn spare() {}\n}\n")
        self.assertEqual([(i.kind, i.name, i.entry) for i in items],
                         [("impl", "Bar", False), ("fn", "Bar::spare", False)])

    def test_const_arguments_do_not_end_headers(self):
        items, _ = CONSISTENCY["rust_items"]("lib.rs", """impl Trait<{ N + 1 }> for Foo {
    fn value() -> Foo<{ N + 1 }> {
        todo!()
    }
}
""")
        self.assertEqual([(i.kind, i.name, i.end) for i in items], [("impl-for", "Foo", 5), ("fn", "Foo::value", 4)])

    def test_a_raw_string_ends_at_its_own_hashes(self):
        for literal in ('r"\\"', 'r#"a " } fn hidden() {"#', 'r##"a "# /* "##', 'br#"" }"#', 'cr#"" }"#',
                        'b"\\" }"', 'c"\\" }"', '"// \\\\"'):
            with self.subTest(literal=literal):
                self.assertEqual(self.functions(f"fn a() {{ f({literal}); }}\nfn b() {{}}\n"), (["a", "b"], [literal]))
        self.assertEqual(self.functions("fn r#type() {}\nfn b() {}\n"), (["type", "b"], []))
        with self.assertRaisesRegex(CONSISTENCY["Unreadable"], "unterminated raw string at line 1"):
            self.functions('fn a() { r##"open"# }\n')

    def test_a_character_literal_is_not_code_or_a_lifetime(self):
        for literal in ("'{'", "'\"'", "'\\''", "'\\\\'", "b'}'", "b'\\''", "'\\x7d'", "'\\u{7d}'", "'\\u{10_FFFF}'", "'é'", "'a'"):
            with self.subTest(literal=literal):
                self.assertEqual(self.functions(f"fn a() {{ f({literal}); }}\nfn b() {{}}\n"), (["a", "b"], [literal]))
        self.assertEqual(self.functions("fn a<'a>(x: &'a str, y: &'static str) -> &'a str { x }\nfn b() {}\n"),
                         (["a", "b"], []))


class Details(Fixture):
    """Matching, naming and output on inputs that are easy to misread."""

    def test_the_copies_section_does_not_depend_on_the_hash_seed(self):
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
            outputs.add(re.sub(rb"in \d+\.\d+ seconds\.", b"in <seconds> seconds.", result.stdout, count=1))
        self.assertEqual(len(outputs), 1, "the report differs between hash seeds")

    def test_an_exact_copy_of_a_file_is_labelled_with_its_own_path(self):
        status, report = self.compare({"src/copy.rs": CHECKSUM + SCALE})
        self.assertEqual(status, 1)
        rows = [(r["item"], r["match"], r["score"]) for r in report["copies"]]
        self.assertIn(("src/copy.rs:1 fn checksum", "src/sum.rs:1 fn checksum", 100), rows)

    def test_a_pure_rename_lists_the_moved_items_under_the_new_path(self):
        self.write({"src/other.rs": None, "src/moved.rs": OTHER})
        head = self.commit({}, "rename")
        status, report = self.report(self.base, head)
        self.assertEqual(items_of(report, "src/moved.rs"), [
            ("moved", "fn", "scale", "1-3", "moved from src/other.rs:1 scale"),
            ("moved", "fn", "shifted", "5-7", "moved from src/other.rs:5 shifted"),
        ])
        self.assertEqual(items_of(report, "src/other.rs"), [])

    def test_two_items_with_one_name_are_both_kept(self):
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

    def test_a_pair_of_changed_items_keeps_its_higher_score(self):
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

    def test_a_subdirectory_working_copy_still_sees_changes_elsewhere(self):
        self.write({"src/sum.rs": CHECKSUM.replace("17;", "19;") + SCALE})
        result = self.run_check("--base", "HEAD", cwd=self.directory / "tools")
        self.assertIn("\n  M src/sum.rs\n", result.stdout, result.stderr)

    def test_an_exported_git_dir_does_not_redirect_the_suite(self):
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

    def test_an_edited_symlink_is_listed_once(self):
        self.base = self.commit({"link": ("symlink", "src/sum.rs")}, "link")
        status, report = self.compare({"link": ("symlink", "src/other.rs")})
        self.assertEqual(status, 1)
        self.assertEqual([r for r in report["gaps"] if r["path"] == "link"],
                         [{"path": "link", "reason": "mode 120000 is not a regular file"}])

    def test_a_pure_deletion_touches_nothing_on_the_empty_side(self):
        self.base = self.commit({"src/sum.rs": CHECKSUM + SCALE + "\n// See old_helper\nfn old_helper() {}\n"},
                                "helper")
        status, report = self.compare({"src/sum.rs": CHECKSUM + SCALE + "\n// See old_helper\n"})
        self.assertEqual([(r["name"], r["sites"]) for r in report["stale_references"]],
                         [("old_helper", ["src/sum.rs:16"])])

    def test_editing_an_unused_helper_reports_no_former_callers(self):
        self.base = self.commit({"src/sum.rs": CHECKSUM + SCALE + "\nfn spare_value() -> u32 { 1 }\n"}, "spare")
        status, report = self.compare({"src/sum.rs": CHECKSUM + SCALE + "\nfn spare_value() -> u32 { 2 }\n"})
        self.assertEqual(report["lost_callers"], [])

    def test_a_move_is_classified_as_a_move(self):
        status, report = self.compare({"src/sum.rs": SCALE.lstrip("\n"), "src/hash.rs": CHECKSUM})
        self.assertEqual([i for i in items_of(report, "src/hash.rs")],
                         [("moved", "fn", "checksum", "1-10", "moved from src/sum.rs:1 checksum")])

    def test_a_rename_is_classified_as_a_rename(self):
        status, report = self.compare({"src/sum.rs": DIGEST.lstrip("\n") + SCALE})
        self.assertEqual([i for i in items_of(report, "src/sum.rs")],
                         [("renamed", "fn", "digest", "1-10", "renamed from src/sum.rs:1 checksum")])

    def test_a_move_plus_rename_is_classified_and_searched_under_the_old_name(self):
        self.base = self.commit({"src/sum.rs": CHECKSUM.replace("pub fn checksum", "pub fn check_sum") + SCALE,
                                 "src/other.rs": "// check_sum seeds the table\n" + OTHER}, "named")
        status, report = self.compare({"src/sum.rs": SCALE.lstrip("\n"), "src/hash.rs": DIGEST.lstrip("\n")})
        self.assertEqual(items_of(report, "src/hash.rs"),
                         [("moved and renamed", "fn", "digest", "1-10", "moved and renamed from src/sum.rs:1 check_sum")])
        self.assertEqual([(r["name"], r["sites"]) for r in report["stale_references"]],
                         [("check_sum", ["src/other.rs:1"])])

    def test_an_impl_with_a_where_clause_is_named_for_its_type(self):
        status, report = self.compare({"src/sum.rs": CHECKSUM + SCALE + """
pub trait Foo {}

pub struct Bar<T>(T);

impl<T> Foo for Bar<T> where T: Fn() -> u32 {
}
"""})
        self.assertIn(("added", "impl-for", "Bar", "20-21", ""), items_of(report, "src/sum.rs"))

    def test_an_edited_helper_does_not_list_a_same_named_private_helper_s_calls(self):
        status, report = self.compare({"src/sum.rs": CHECKSUM + SCALE.replace("* 3", "* 4")})
        rows = {r["item"]: r for r in report["callers"]}
        self.assertEqual(rows["src/sum.rs:12 fn scale"]["sites"], ["src/main.rs:6"])

    def test_an_annotated_copy_is_still_a_strong_match(self):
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

    def test_a_moved_helper_that_lost_its_only_local_caller_is_reported(self):
        helper = "pub fn moved_helper(value: u32) -> u32 {\n    value.rotate_left(3).wrapping_mul(7) ^ 0x55\n}\n"
        caller = "\npub fn caller() -> u32 {\n    moved_helper(1)\n}\n"
        self.base = self.commit({"src/old.rs": helper + caller, "src/new.rs": "pub mod tests;\n"}, "helper")
        _, report = self.compare({"src/old.rs": caller.replace("moved_helper(1)", "1").lstrip(),
                                  "src/new.rs": "pub mod tests;\n" + helper})
        self.assertEqual([(r["item"], r["last_seen"]) for r in report["lost_callers"]],
                         [("src/new.rs:2 fn moved_helper", ["src/old.rs"])])

    def test_a_const_extern_function_and_an_inner_doc_comment_are_read_as_such(self):
        items, _ = CONSISTENCY["rust_items"]("src/x.rs", '//! About the module.\nconst extern "C" fn callback() {}\n')
        self.assertEqual([(i.kind, i.name, i.start) for i in items], [("fn", "callback", 2)])

    def test_a_path_that_is_not_utf_8_prints_escaped(self):
        # Name an existing blob in the index: macOS cannot create a file with this name.
        blob = self.git("rev-parse", "HEAD:src/sum.rs")
        for path in (b"bad\x9f.txt", "bad\u009f.txt".encode("utf-8")):
            self.git("update-index", "--add", "--cacheinfo", b"100644," + blob.encode() + b"," + path)
        self.git("commit", "-q", "-m", "odd name")
        head = self.git("rev-parse", "HEAD")
        result = subprocess.run([sys.executable, "-I", str(CHECK), "-C", str(self.directory),
                                 "--base", self.base, "--head", head],
                                capture_output=True, check=False, env=scrubbed())
        self.assertEqual((result.returncode, result.stderr), (1, b""))
        self.assertIn(b"bad\\x9f.txt", result.stdout)
        self.assertIn(b"bad\\u009f.txt", result.stdout)

    def test_markdown_shell_and_comment_references(self):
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

    def test_a_parenthesised_decorator_is_read(self):
        status, report = self.compare({
            "tools/deco.py": "@(\n    staticmethod\n)\ndef handler():\n    pass\n",
            # An item starts at its `@`, so that its text is a complete statement.
            "tools/klass.py": "class K:\n    @(\n        staticmethod\n    )\n    def handler():\n        pass\n",
        })
        self.assertIn(("added", "def", "handler", "1-5", ""), items_of(report, "tools/deco.py"))
        self.assertIn(("added", "def", "K.handler", "2-6", ""), items_of(report, "tools/klass.py"))

    def test_a_relative_diff_setting_does_not_hide_paths_outside_the_directory(self):
        self.git("config", "diff.relative", "true")
        self.write({"src/sum.rs": CHECKSUM.replace("17;", "19;") + SCALE,
                    "tools/tool.py": TOOL.replace("result = 0", "result = 1")})
        result = self.run_check("--base", "HEAD", cwd=self.directory / "tools")
        self.assertEqual([line for line in result.stdout.splitlines() if line.startswith("  M ")],
                         ["  M src/sum.rs", "  M tools/tool.py"], result.stderr)

    def test_an_exported_git_dir_does_not_redirect_the_checker(self):
        head = self.commit({"src/sum.rs": CHECKSUM.replace("17;", "19;") + SCALE}, "tune")
        with tempfile.TemporaryDirectory() as other:
            subprocess.run(["git", "init", "-q", other], check=True, env=scrubbed(), capture_output=True)
            env = dict(scrubbed(), GIT_DIR=str(Path(other) / ".git"), GIT_WORK_TREE=other,
                       GIT_INDEX_FILE=str(Path(other) / "elsewhere-index"))
            result = subprocess.run([sys.executable, "-I", str(CHECK), "-C", str(self.directory),
                                     "--base", self.base, "--head", head],
                                    capture_output=True, text=True, check=False, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(": 1 changed paths\n  M src/sum.rs\n", result.stdout)

    def test_explicit_empty_revisions_are_errors(self):
        self.git("update-ref", "refs/remotes/origin/main", self.base)
        for args in (("--base", "", "--head", "HEAD"), ("--base", "HEAD", "--head", "")):
            with self.subTest(args=args):
                self.assertEqual(self.run_check(*args).returncode, 2)

    def test_the_default_base_uses_the_requested_head(self):
        head = self.commit({"src/sum.rs": CHECKSUM.replace("17;", "19;") + SCALE}, "tune")
        self.git("update-ref", "refs/remotes/origin/main", head)
        self.git("checkout", "-q", "--detach", self.base)
        result = self.run_check("--head", head)
        self.assertIn(f"Compared {head} with {head}", result.stdout)
        self.assertIn("0 changed paths", result.stdout)

    def test_main_restores_git_variables_on_success_and_failure(self):
        for rev, status in (("HEAD", 0), ("missing", 2)):
            with self.subTest(rev=rev), patch.dict(os.environ, GIT_DIR="unused"), patch("sys.stdout"), patch("sys.stderr"):
                self.assertEqual(CONSISTENCY["main"](["-C", str(self.directory), "--base", rev, "--head", "HEAD"]), status)
                self.assertTrue(os.environ.get("GIT_DIR") == "unused")

    def test_unexpected_failures_return_two(self):
        for api, error in (("ast.parse", RecursionError), ("ast.unparse", RecursionError),
                           ("sys.stdout.write", RuntimeError)):
            with self.subTest(api=api), patch.dict(os.environ), patch(api, side_effect=error), patch("sys.stderr"):
                CONSISTENCY["Tree"].cache.clear()
                self.assertEqual(CONSISTENCY["main"](["-C", str(self.directory), "--base", "HEAD", "--head", "HEAD"]), 2)

    def test_an_unchanged_helper_inside_a_new_body_is_a_match(self):
        body = "\n".join(CHECKSUM.split("\n")[1:-3])
        big = ("\npub fn bigger(data: &[u8]) -> u32 {\n"
               + "".join(f"    let v{k} = data.len() as u32 * {k} + {k * 7};\n" for k in range(14))
               + body + "\n    total.rotate_left(5) ^ (data.len() as u32)\n}\n")
        status, report = self.compare({"src/sum.rs": CHECKSUM + SCALE + big})
        rows = [(r["item"], r["match"], r["strength"], r["shape"]) for r in report["copies"]
                if "bigger" in r["item"]]
        self.assertEqual(rows, [("src/sum.rs:16 fn bigger", "src/sum.rs:1 fn checksum", "strong",
                                 "contains the match")])

    def test_a_renamed_helper_that_lost_its_only_caller_is_reported(self):
        helper = "\npub fn old_helper() -> u32 {\n    41\n}\n"
        main = MAIN.replace('    println!("{}", other', '    println!("{}", sum::old_helper());\n    println!("{}", other')
        self.base = self.commit({"src/sum.rs": CHECKSUM + SCALE + helper, "src/main.rs": main}, "helper")
        status, report = self.compare({"src/sum.rs": CHECKSUM + SCALE + helper.replace("old_helper", "new_helper"),
                                       "src/main.rs": MAIN})
        self.assertEqual(report["lost_callers"], [{"item": "src/sum.rs:16 fn new_helper", "last_seen": ["src/main.rs"]}])

    def test_an_edited_cfg_variant_is_compared_with_its_sibling(self):
        body = "\n".join(CHECKSUM.split("\n")[1:-2])
        twins = ('#[cfg(unix)]\npub fn guard(data: &[u8]) -> u32 {\n' + body + "\n}\n\n"
                 '#[cfg(not(unix))]\npub fn guard(data: &[u8]) -> u32 {\n' + body + "\n}\n")
        self.base = self.commit({"src/guard.rs": twins}, "twins")
        status, report = self.compare({"src/guard.rs": twins.replace("17;", "19;", 1)})
        self.assertIn(("src/guard.rs:1 fn guard", "src/guard.rs:13 fn guard", "strong"),
                      [(r["item"], r["match"], r["strength"]) for r in report["copies"]])

    def test_a_removed_call_to_a_private_helper_does_not_charge_another_file_s_helper(self):
        self.base = self.commit({"src/main.rs": MAIN.replace('    println!("{}", sum::scale(2));\n', "")},
                                "sum::scale unused")
        status, report = self.compare({"src/other.rs": OTHER.replace("    scale(4)\n", "    4\n")})
        self.assertEqual(report["lost_callers"], [{"item": "src/other.rs:1 fn scale", "last_seen": ["src/other.rs"]}])

    def test_an_equal_score_prefers_the_same_name(self):
        self.base = self.commit({"src/keep.rs": "fn keep() {}\n"}, "keep")
        status, report = self.compare({"src/keep.rs": None, "src/moved.rs": "fn spare() {}\nfn keep() {}\n"})
        self.assertEqual(items_of(report, "src/moved.rs"),
                         [("added", "fn", "spare", "1-1", ""), ("moved", "fn", "keep", "2-2", "moved from src/keep.rs:1 keep")])

    def test_a_range_end_call_is_a_caller(self):
        helper = "\npub fn count_items() -> u32 {\n    3\n}\n"
        main = MAIN.replace("fn main() {\n", "fn main() {\n    for _ in 0..count_items() {}\n")
        self.base = self.commit({"src/sum.rs": CHECKSUM + SCALE + helper, "src/main.rs": main}, "range")
        status, report = self.compare({"src/main.rs": MAIN})
        self.assertEqual(report["lost_callers"], [{"item": "src/sum.rs:16 fn count_items", "last_seen": ["src/main.rs"]}])

    def test_an_edited_standalone_comment_is_listed_for_manual_review(self):
        self.base = self.commit({"src/sum.rs": CHECKSUM + "\n// tuned by hand\n" + SCALE,
                                 "tools/tool.py": TOOL.replace("\n\nif __name__", "\n\n# tuned by hand\n\nif __name__")},
                                "comments")
        status, report = self.compare({"src/sum.rs": CHECKSUM + "\n// tuned by measurement\n" + SCALE,
                                       "tools/tool.py": TOOL.replace("\n\nif __name__",
                                                                     "\n\n# tuned by measurement\n\nif __name__")})
        self.assertEqual(status, 1)
        self.assertEqual(sorted((r["path"], r["reason"]) for r in report["manual"]),
                         [("src/sum.rs", "changed lines outside any recognised item: 12"),
                          ("src/sum.rs", "changed lines outside any recognised item: 12 (base)"),
                          ("tools/tool.py", "changed lines outside any recognised item: 14"),
                          ("tools/tool.py", "changed lines outside any recognised item: 14 (base)")])

    def test_impl_generics_with_an_arrow_and_impls_without_for(self):
        status, report = self.compare({"src/sum.rs": CHECKSUM + SCALE + """
pub trait Trait {}

pub struct Bar<F>(F);

impl<F: Fn() -> u32> Trait for Bar<F> {}

impl<F: Fn() -> u32> Bar<F> {}

impl<T> Bar<T> where T: for<'a> Fn(&'a u8) {}
"""})
        impls = [i for i in items_of(report, "src/sum.rs") if i[1].startswith("impl")]
        self.assertEqual(impls, [("added", "impl-for", "Bar", "20-20", ""), ("added", "impl", "Bar", "22-22", ""),
                                 ("added", "impl", "Bar", "24-24", "")])

    def test_the_help_names_the_markdown_reader(self):
        result = subprocess.run([sys.executable, "-I", str(CHECK), "--help"], capture_output=True, text=True,
                                check=False)
        self.assertIn("Markdown by its headings", " ".join(result.stdout.split()))

    def test_the_help_explains_clean_results(self):
        help_text = " ".join(self.run_check("--help").stdout.split())
        for limit in ("40 tokens", "snake_case", "at most three definitions", "same language", "runpy"):
            with self.subTest(limit=limit):
                self.assertIn(limit, help_text)


class Summary(Fixture):
    def summary(self, files):
        """Render the summary from a committed change."""
        head = self.commit(files, "change")
        return self.run_check("--base", self.base, "--head", head, "--summary")

    def test_decisions_gaps_checklist_and_inventory_are_in_review_order(self):
        self.base = self.commit({"untouched.py": "def broken(:\n"}, "parser gap")
        result = self.summary({
            "src/sum.rs": CHECKSUM + SCALE + DIGEST,
            "docs/guide.md": "# Guide\n",
            "changed.py": "def broken(:\n",
        })
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue(result.stdout.startswith("Incomplete (2 findings).\n"))
        labels = ("[strong 100]", "New definitions", "Changed paths without parser coverage",
                  "Unchanged files the parser could not read: 1", "Reviewer checklist", "<details>")
        positions = [result.stdout.index(label) for label in labels]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(result.stdout.count("- [ ] "), 12)
        self.assertIn("Guide", result.stdout.split("<details>", 1)[1])
        self.assertIn("changed.py", result.stdout.split("Reviewer checklist", 1)[0])

    def test_complete_findings_are_counted_without_coverage_gaps(self):
        result = self.summary({"src/lonely.rs": "fn orphan() {}\n"})
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue(result.stdout.startswith("Complete with 1 finding.\n"))
        self.assertNotIn("Changed paths without parser coverage", result.stdout)

    def test_summary_limits_utf8_bytes_and_keeps_findings_and_checklist(self):
        title = "é" * 1000
        result = self.summary({"docs/long.md": "".join(f"# {index} {title}\n" for index in range(80)),
                               "src/lonely.rs": "fn orphan() {}\n"})
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertLessEqual(len(result.stdout.encode()), 128 * 1024)
        self.assertIn("Inventory shortened", result.stdout)
        self.assertIn("fn orphan", result.stdout)
        self.assertEqual(result.stdout.count("- [ ] "), 12)
        self.assertTrue(result.stdout.endswith("</details>\n"))
        self.assertIn(title, result.stdout)
        self.assertNotIn(f"79 {title}", result.stdout)
        full = self.run_check("--base", self.base, "--head", "HEAD")
        self.assertIn(f"79 {title}", full.stdout)
        short = self.summary({"docs/long.md": "# Short\n"})
        self.assertNotIn("Inventory shortened", short.stdout)

    def test_shortened_summary_command_runs_in_a_pr_branch_checkout(self):
        self.base = self.commit({
            "scripts/check-consistency.py": CHECK.read_bytes(),
        }, "install checker")
        self.git("update-ref", "refs/remotes/origin/main", self.base)
        self.git("switch", "-q", "-c", "proposed")
        title = "é" * 1000
        result = self.summary({"docs/long.md": "".join(f"# {index} {title}\n" for index in range(80))})
        command = re.search(r"\x60(python3 -I scripts/check-consistency\.py[^\x60]*)\x60", result.stdout)
        self.assertIsNotNone(command, result.stdout[:1000])
        self.assertEqual(command.group(1), "python3 -I scripts/check-consistency.py")
        full = subprocess.run(shlex.split(command.group(1)), cwd=self.directory, env=scrubbed(),
                              capture_output=True, text=True, check=False)
        self.assertEqual(full.returncode, 0, full.stderr)
        self.assertIn(f"Compared {self.base} with ", full.stdout)
        self.assertIn(f"79 {title}", full.stdout)

    def test_summary_keeps_a_report_that_exactly_fits(self):
        _, report = self.compare({"docs/guide.md": "# X\n"})
        out = io.StringIO()
        CONSISTENCY["render"](report, out, 0, summary=True)
        extra = 128 * 1024 - len(out.getvalue().encode("utf-8"))
        report["paths"][0]["items"][0]["name"] += "é" * (extra // 2) + "x" * (extra % 2)
        out = io.StringIO()
        CONSISTENCY["render"](report, out, 0, summary=True)
        self.assertNotIn("Inventory shortened", out.getvalue()[:2000])
        self.assertEqual(len(out.getvalue().encode("utf-8")), 128 * 1024)

    def test_full_report_ends_with_every_unchanged_parser_gap(self):
        paths = [f"unreadable-{index}.py" for index in range(6)]
        self.base = self.commit({path: "def broken(:\n" for path in paths}, "parser gaps")
        result = self.summary({"docs/guide.md": "# Guide\n"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Unchanged files the parser could not read: 6", result.stdout)
        self.assertNotIn(paths[0], result.stdout)
        full = self.run_check("--base", self.base)
        self.assertEqual(full.returncode, 0, full.stderr)
        self.assertEqual([line.strip() for line in full.stdout.splitlines()[-len(paths):]], paths)

    def assert_inventory_contains_inert_text(self, title):
        """Check the Markdown context of a heading label carried by the inventory."""
        result = self.summary({"docs/guide.md": f"# {title}\n"})
        self.assertEqual(result.returncode, 0, result.stderr)
        _, marker, inventory = result.stdout.partition("\n\n<details>\n")
        self.assertTrue(marker, result.stdout)
        self.assertRegex(inventory, r"\A<summary>[^\n]+</summary>\n\n(?: {4}[^\n]*\n)+\n</details>\n\Z")
        self.assertEqual(sum(title in line for line in inventory.splitlines() if line.startswith("    ")), 1)

    def test_filename_cannot_insert_a_heading(self):
        result = self.summary({"prefix\n# forged.md": "# Guide\n"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(r"prefix\n# forged.md", result.stdout)
        self.assertNotIn("\n# forged", result.stdout)

    def test_filename_escapes_distinguish_controls_from_literal_backslashes(self):
        result = self.summary({"raw\nname.md": "# One\n", r"raw\nname.md": "# Two\n",
                               "plain.md": "# Three\n"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("\n      A " + r"raw\nname.md" + "\n", result.stdout)
        self.assertIn("\n      A " + r"raw\\nname.md" + "\n", result.stdout)
        self.assertIn("\n      A plain.md\n", result.stdout)

    def test_findings_put_untrusted_filenames_inside_a_code_block(self):
        result = self.summary({"<img src=x>\r\x1b.py": "def broken(:\n"})
        self.assertIn("\n### Changed paths without parser coverage\n\n"
                      + "      " + r"<img src=x>\r\x1b.py" + ":", result.stdout)
        self.assertNotIn("\x1b", result.stdout)

    def test_item_name_cannot_insert_a_link(self):
        self.assert_inventory_contains_inert_text("[link](https://example.invalid)")

    def test_item_name_cannot_insert_a_picture(self):
        self.assert_inventory_contains_inert_text("![picture](https://example.invalid)")

    def test_item_name_cannot_insert_html(self):
        self.assert_inventory_contains_inert_text("<img src=x>")

    def test_item_name_cannot_insert_table_cells(self):
        self.assert_inventory_contains_inert_text("| fake | cells |")

    def test_item_name_cannot_close_the_code_block(self):
        self.assert_inventory_contains_inert_text("``` </details>")


class CiReport(Fixture):
    def merge(self, scripts=None, proposed=None):
        """Build both parents from the fixture base and check out their simulated merge."""
        self.git("switch", "-q", "-C", "proposed", self.base)
        head = self.commit(proposed or {"docs/guide.md": "# Guide\n"}, "PR head")
        self.git("switch", "-q", "-C", "main", self.base)
        first = self.commit(scripts or {"docs/base.md": "# Base advanced\n"}, "base advanced")
        self.git("merge", "-q", "--no-ff", "--no-edit", "proposed")
        return first, head, self.git("rev-parse", "HEAD")

    def run_step(self, head, merge, *, shorten_timeout=False, summary_unwritable=False):
        """Replay the actual gates report step against the fixture checkout."""
        workflow = CHECK.parent.parent / ".github/workflows/ci.yml"
        guard = runpy.run_path(str(CHECK.with_name("check-fork-guard.py")))
        helpers = runpy.run_path(str(CHECK.with_name("workflow-test-support.py")))
        _, jobs = helpers["workflow_mappings"](guard, workflow.name, workflow.read_text())
        steps = guard["job_steps"](jobs["gates"], "expected gates steps")
        advice = [step for step in steps if step.get("name") == "Publish consistency advice"]
        self.assertEqual(len(advice), 1, "gates must publish consistency advice")
        self.assertEqual(steps[0]["with"]["fetch-depth"], "0")
        self.assertEqual(steps[1]["name"], "check runner workspace permissions")
        self.assertIs(steps[2], advice[0])
        self.assertEqual(advice[0]["if"], "github.event_name == 'pull_request'")
        self.assertEqual(advice[0].get("env", {}).get("PR_HEAD_SHA"), "$" + "{{ github.event.pull_request.head.sha }}")
        tests = [step for step in steps if step.get("run") == "python3 -I scripts/test-check-consistency.py"]
        self.assertEqual(len(tests), 1)
        self.assertTrue({"if", "continue-on-error"}.isdisjoint(tests[0]))
        command = helpers["literal_run"](advice[0])
        if shorten_timeout:
            self.assertIn("timeout=60", command)
            command = command.replace("timeout=60", "timeout=0.5")
        with tempfile.TemporaryDirectory() as scratch:
            summary = Path(scratch) / "summary.md"
            if summary_unwritable:
                summary.mkdir()
            env = dict(scrubbed(), GITHUB_SHA=merge, GITHUB_STEP_SUMMARY=str(summary), RUNNER_TEMP=scratch)
            if head is not None:
                env["PR_HEAD_SHA"] = head
            result = subprocess.run(["bash", "-e", "-c", command], cwd=self.directory,
                                    capture_output=True, text=True, timeout=10, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            return None if summary_unwritable else summary.read_text(encoding="utf-8"), result.stdout

    def test_summary_write_failure_keeps_the_report_in_the_log(self):
        _, head, merge = self.merge({
            "scripts/check-consistency.py": CHECK.read_bytes(),
        })
        _, log = self.run_step(head, merge, summary_unwritable=True)
        self.assertIn("| Complete without findings.", log)
        self.assertIn("| </details>", log)
        self.assertEqual(log.count("Could not write the consistency report to the job summary."), 1)

    def test_diagnostic_does_not_discard_completed_reports(self):
        for expected in ("Complete without findings.", "Complete with 1 finding."):
            with self.subTest(expected=expected):
                diagnostic = b'print("SyntaxWarning: <img src=x>\\x1b\\nsecond line", file=sys.stderr)\n    '
                proposed = {"docs/guide.md": "# Guide\n"} if expected.startswith("Complete without") else {
                    "src/lonely.rs": "fn orphan() {}\n",
                }
                _, head, merge = self.merge({
                    "scripts/check-consistency.py": CHECK.read_bytes().replace(
                        b"sys.exit(main())", diagnostic + b"sys.exit(main())"),
                }, proposed=proposed)
                summary, log = self.run_step(head, merge)
                self.assertTrue(summary.startswith(expected), summary)
                note = r"Checker note: SyntaxWarning: <img src=x>\x1b"
                self.assertIn("\n\n    " + note + "\n", summary)
                self.assertIn(note, log)
                self.assertNotIn("second line", summary + log)

    def test_rejects_a_truncated_summary(self):
        checklist = "\n## Reviewer checklist\n\n- [ ] Review\n"
        inventory = "\n<details>\n<summary>Inventory: 1 changed paths</summary>\n\n    A docs/guide.md\n"
        for ending in ("", inventory + "\n</details>\n", checklist + inventory):
            with self.subTest(ending=ending):
                body = ("import sys\n"
                        "print('Complete without findings.\\n')\n"
                        "print(f'Compared {sys.argv[2]} with {sys.argv[4]} in 0.00 seconds.')\n"
                        f"print({ending!r}, end='')\n")
                _, head, merge = self.merge({"scripts/check-consistency.py": body})
                summary, _ = self.run_step(head, merge)
                self.assertIn("DID NOT FINISH: checker produced an invalid summary.", summary)

    def test_compares_the_checked_out_merge_to_its_first_parent_with_base_scripts(self):
        """Legacy checkers load their sibling from the trusted first parent."""
        dependent = CHECK.read_bytes().replace(
            b"import argparse",
            b"from pathlib import Path\nimport runpy\n"
            b"runpy.run_path(str(Path(__file__).with_name('ci-changes.py')))\nimport argparse",
        )
        self.base = self.commit({
            "scripts/check-consistency.py": dependent,
            "scripts/ci-changes.py": "PASS = True\n",
        }, "trusted scripts")
        first, head, merge = self.merge(proposed={
            "docs/guide.md": "# Guide ##[error]label ::error::label\n",
            "scripts/check-consistency.py": "raise SystemExit('ran checkout checker')\n",
            "scripts/ci-changes.py": "raise SystemExit('ran checkout dependency')\n",
        })
        summary, log = self.run_step(head, merge)
        self.assertRegex(summary, rf"Compared {first} with {merge} in \d+\.\d+ seconds")
        self.assertIn("Guide ##[error]label ::error::label", summary)
        self.assertNotIn("docs/base.md", summary)
        self.assertNotIn("ran checkout", log)
        self.assertNotIn("##[error]", log)
        self.assertNotIn("::error::", log)

    def test_refuses_an_event_merge_that_is_not_the_checkout(self):
        first, head, merge = self.merge()
        self.git("checkout", "-q", "--detach", first)
        summary, _ = self.run_step(head, merge)
        self.assertTrue(summary.startswith("DID NOT FINISH:"))
        self.assertIn("checkout does not match the event merge commit", summary)

    def test_requires_two_parents(self):
        first, head, merge = self.merge()
        self.git("checkout", "-q", "--detach", head)
        summary, _ = self.run_step(head, head)
        self.assertIn("expected a merge commit with two parents", summary)
        octopus = self.git("commit-tree", f"{merge}^{{tree}}", "-p", first, "-p", head,
                           "-p", self.base, "-m", "octopus")
        self.git("checkout", "-q", "--detach", octopus)
        summary, _ = self.run_step(head, octopus)
        self.assertIn("expected a merge commit with two parents", summary)

    def test_requires_the_pr_head_as_the_second_parent(self):
        first, _, merge = self.merge()
        summary, _ = self.run_step(first, merge)
        self.assertIn("second parent does not match the pull request head", summary)

    def test_missing_pr_head_is_advisory(self):
        _, _, merge = self.merge()
        summary, _ = self.run_step(None, merge)
        self.assertIn("DID NOT FINISH:", summary)
        self.assertIn("PR_HEAD_SHA", summary)

    def test_legacy_checker_explains_unavailable_summary(self):
        first, head, merge = self.merge({
            "scripts/check-consistency.py": (
                "import argparse\nparser = argparse.ArgumentParser()\n"
                "parser.add_argument('--base')\nparser.add_argument('--head')\nparser.parse_args()\n"
            ),
        })
        summary, _ = self.run_step(head, merge)
        self.assertTrue(summary.startswith("DID NOT FINISH:"))
        self.assertIn("first-parent checker does not support CI summaries yet", summary)
        self.assertIn(first, summary)
        self.assertIn(merge, summary)

    def test_missing_base_checker_is_visible(self):
        """Report a missing trusted checker even if the proposed tree supplies one."""
        _, head, merge = self.merge(proposed={"scripts/check-consistency.py": CHECK.read_bytes()})
        summary, _ = self.run_step(head, merge)
        self.assertTrue(summary.startswith("DID NOT FINISH:"))
        self.assertIn("first parent cannot supply scripts/check-consistency.py", summary)

    def test_first_parent_checker_can_run_without_a_sibling(self):
        """A first-parent checker with no dependencies can publish its report."""
        first, head, merge = self.merge({"scripts/check-consistency.py": CHECK.read_bytes()})
        summary, _ = self.run_step(head, merge)
        self.assertTrue(summary.startswith("Complete without findings."), summary)
        self.assertIn(f"Compared {first} with {merge}", summary)

    def test_failed_checker_runs_are_advisory_and_explain_the_reason(self):
        for body, reason in (
            ("raise RuntimeError('boom')", "checker produced no summary"),
            ("raise SystemExit(2)", "checker exited with status 2"),
            ("import os, signal; os.kill(os.getpid(), signal.SIGTERM)", "checker was terminated by signal 15"),
            ("", "checker produced no summary"),
            ("print('unrelated output')", "checker produced an invalid summary"),
            ("import time; time.sleep(4)", "checker exceeded its time limit"),
        ):
            with self.subTest(reason=reason):
                first, head, merge = self.merge({"scripts/check-consistency.py": body})
                summary, log = self.run_step(head, merge, shorten_timeout="time.sleep" in body)
                self.assertTrue(summary.startswith("DID NOT FINISH:"))
                self.assertIn(reason, summary)
                self.assertIn(first, summary)
                self.assertIn(merge, summary)
                self.assertIn(reason, log)


if __name__ == "__main__":
    unittest.main()
