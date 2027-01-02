#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""A pull request from a fork never runs on this repository's own runners.

  scripts/check-fork-guard.py              check .github/workflows (exit 1 on a refusal)
  scripts/check-fork-guard.py --self-test  paired controls, then the real tree
  scripts/check-fork-guard.py --public     check hosted jobs and scoped permissions

The explicit public mode retains the private fixture controls and adds hosted
runner, permission, checkout, reusable witness and failure-propagation checks.
The byte-pinned PR metadata check and scheduled canary use
pull-requests: read. The byte-pinned main-only label sync uses issues: write.
The byte-pinned release publish job uses the release approval environment
and writes release contents and attestations.
The public reader accepts a narrow canonical YAML subset and rejects unknown
representations. It is a static check of committed files, not the runner access
boundary: a fork can edit its own guard. Repository and runner-group settings
must independently deny the private fleet access to public contribution jobs.

Four rules over every workflow file:

  1. A job whose runner is not a literal GitHub-hosted image label carries
     GUARD, verbatim and alone on its line, as its one job-level `if:`. "Not a
     literal hosted label" rather than "names self-hosted": runners are chosen
     by label, so `runs-on: [granary]` reaches the fleet without the word, and
     an expression or a missing `runs-on` (a reusable-workflow call) cannot be
     read as hosted. "Alone on its line": a more-indented line below it, or a
     block scalar, folds into the condition (`GUARD || true`), so either is
     refused. The one exception is `ci-green`, which a fork must fail rather
     than skip, since a skipped required check reads as a pass. It carries
     `if: always()` alone, its `runs-on` sends a fork to a hosted image through
     GUARD itself, and its first step is exactly REFUSAL_STEP, failing a fork
     with "needs maintainer import"; nothing in it or its workflow may let
     that step fail softly (`continue-on-error`, `defaults`).
  2. No non-comment line may name `pull_request_target`.
  3. A workflow that names a pull request's head anywhere
     (`github.event.pull_request.head.` outside GUARD and FORK,
     `github.head_ref`, `refs/pull/`) names no secret anywhere, in any key
     order: a head named in an `env:` reaches a checkout through `env.X`. A
     form this reader cannot resolve is refused wherever it appears: a block
     scalar on `ref:` or `repository:`, an indexed context (`github[...]`,
     `x['y']`), or an expression that does not close on its own line.
  4. A workflow with a job on its own runners triggers only on TRIGGERS. GUARD
     reads `pull_request` alone, so another event carrying a fork's code (a
     review, a comment, `workflow_run`, a merge queue) would pass it.

The parser reads the small schema these workflows use and refuses a shape it
does not recognise rather than assuming it is safe.

WHAT THIS IS NOT: a boundary against a hostile fork. A `pull_request` run
executes the workflow file from the pull request's merge commit, so a fork can
delete the guard in its own copy. The guard stops this repository's own
workflows from scheduling fork code on its runners by accident; the boundary
against a hostile fork is the owner's fork-approval setting, which no file in
the tree can hold.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
from runpy import run_path
import sys

GUARD = ("github.event_name != 'pull_request'"
         " || github.event.pull_request.head.repo.full_name == github.repository")
FORK = ("github.event_name == 'pull_request'"
        " && github.event.pull_request.head.repo.full_name != github.repository")
HOSTED = re.compile(r"(ubuntu|macos|windows)-[0-9a-z.-]+")
TRIGGERS = {"push", "pull_request", "schedule", "workflow_dispatch"}
# check_merge_group_trigger covers merge_group; workflow_dispatch may gain inputs.
CI_TRIGGERS = {
    "push": {"branches": ["main"]},
    "pull_request": "",
    "schedule": [{"cron": "'17 9 * * *'"}],
}
ROUTED = re.compile(r"\(" + re.escape(GUARD)
                    + r"\) && (?:\(vars\.CI_GREEN_SELF_HOSTED == 'true'"
                    + r" \|\| github\.event_name != 'pull_request'\) && )?"
                    + r"fromJSON\('(\[[^']*\])'\) \|\| '([^']+)'")
HEAD_REF = re.compile(r"github\.event\.pull_request\.head\b|github\.head_ref|refs/pull/")
QUOTED_KEY = re.compile(r"^\s*(-\s*)?([\"'][^\"']*[\"']\s*:|\?(\s|$))")
SECRET = re.compile(r"\bsecrets\b")
EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}")
INDEXED = re.compile(r"[\w\])]\s*\[")
BLOCK_CHECKOUT = re.compile(r"\b(ref|repository)\s*:\s*[|>]")
JOB = re.compile(r"  ([A-Za-z0-9_-]+):\s*(#.*)?")
# ci-green's first step, line for line; NOTICE stands for its message line.
NOTICE = re.compile(r'            echo "::error::needs maintainer import[^"$`\\]*"')
REFUSAL_STEP = (
    "      - name: fork pull request needs maintainer import",
    "        env:",
    f"          FORK: ${{{{ {FORK} }}}}",
    "        run: |",
    '          if [ "$FORK" != false ]; then',
    NOTICE,
    "            exit 1",
    "          fi",
)


def uncommented(text, *, keep_literal_runs=False):
    """Read structure, optionally retaining the original lines inside literal run blocks."""
    lines, pending = [], []
    run_indent = content_indent = None
    for line in (text.split("\n") if keep_literal_runs else text.splitlines()):
        if run_indent is not None:
            stripped = line.lstrip(" ")
            indent = len(line) - len(stripped)
            if not stripped:
                pending.append(line)
                continue
            if content_indent is None and indent > run_indent:
                content_indent = indent
            if content_indent is not None and indent >= content_indent:
                lines.extend(blank.ljust(content_indent) for blank in pending)
                pending.clear()
                lines.append(line)
                continue
            pending.clear()
            run_indent = content_indent = None
        if line.strip() and not line.lstrip().startswith("#"):
            lines.append(line)
            if keep_literal_runs:
                # Match the same spacing around the block indicator as public_mapping.
                run = re.fullmatch(r"( *)(- )?run: \s*\|(?:\s+#.*)?\s*", line)
                if run:
                    run_indent = len(run[1]) + len(run[2] or "")
    return lines


def workflow_preamble(lines):
    return lines[:lines.index("jobs:")] if "jobs:" in lines else lines


def workflow_root(lines):
    """Read root properties on either side of the canonical jobs block."""
    preamble = workflow_preamble(lines)
    end = len(preamble) + 1
    while end < len(lines) and lines[end].startswith(" "):
        end += 1
    return preamble + lines[end:]


def value(line):
    """The scalar after `key:`, without a trailing comment or `${{ }}` wrapper."""
    text = re.sub(r"\s+#.*$", "", line.split(":", 1)[1]).strip()
    inner = re.fullmatch(r"\$\{\{\s*(.*?)\s*\}\}", text)
    return inner[1] if inner and "${{" not in inner[1] else text


def triggers(lines, name):
    start = [i for i, line in enumerate(lines) if re.match(r"on:", line)]
    if len(start) != 1:
        raise ValueError(f"{name}: no single readable `on:` trigger list")
    inline = lines[start[0]][3:].strip()
    if inline:
        listed = re.fullmatch(r"\[([a-z_, ]+)\]|([a-z_]+)", inline)
        if listed is None:
            raise ValueError(f"{name}: unreadable `on:` trigger list")
        return {item.strip() for item in (listed[1] or listed[2]).split(",")}
    found = set()
    for line in lines[start[0] + 1:]:
        if not line.startswith(" "):
            break
        key = re.fullmatch(r"  ([a-z_]+):.*", line)
        if key:
            found.add(key[1])
        elif not line.startswith("   "):
            raise ValueError(f"{name}: unreadable `on:` trigger list")
    if not found:
        raise ValueError(f"{name}: no single readable `on:` trigger list")
    return found


def jobs(lines, name):
    start = [i for i, line in enumerate(lines) if line == "jobs:"]
    if len(start) != 1:
        raise ValueError(f"{name}: no single `jobs:` block")
    blocks, current = {}, None
    for line in lines[start[0] + 1:]:
        if not line.startswith(" "):
            break
        header = JOB.fullmatch(line)
        if header:
            if header[1] in blocks:
                raise ValueError(f"{name}: job {header[1]} is declared twice")
            current = header[1]
            blocks[current] = []
        elif current is None or not line.startswith("    "):
            raise ValueError(f"{name}: unreadable job declaration: {line.strip()}")
        else:
            blocks[current].append(line)
    if not blocks:
        raise ValueError(f"{name}: no jobs")
    return blocks


def job_span(text, job):
    """Locate a canonical job's source, including comments, for workflow controls."""
    _, section = text.split("\njobs:\n", 1)
    offset = len(text) - len(section)
    headers = list(re.finditer(r"(?m)^  ([A-Za-z0-9_-]+):[^\n]*\n", section))
    matches = [index for index, header in enumerate(headers) if header[1] == job]
    if len(matches) != 1:
        raise ValueError(f"expected one workflow job named {job}")
    index, = matches
    end = headers[index + 1].start() if index + 1 < len(headers) else len(section)
    return offset + headers[index].start(), offset + end


def runs_on(body):
    keys = [i for i, line in enumerate(body) if re.match(r"    runs-on:", line)]
    if len(keys) > 1:
        raise ValueError("runs-on is declared twice")
    if not keys:
        return None
    text = value(body[keys[0]])
    for line in body[keys[0] + 1:]:
        if not line.startswith("     "):
            break
        text += " " + line.strip()
    return text


def first_step(body):
    try:
        steps = body.index("    steps:")
    except ValueError:
        return []
    step = []
    for line in body[steps + 1:]:
        if line.startswith("      - ") and step:
            break
        if not line.startswith("      "):
            break
        step.append(line)
    return step


def conditions(body):
    """The job-level `if:` values, each refused unless it stands alone on its line."""
    found = []
    for i, line in enumerate(body):
        if re.match(r"    if:", line):
            text = value(line)
            if not text or text[0] in "|>" or body[i + 1:i + 2] and body[i + 1].startswith("     "):
                raise ValueError("its job-level `if:` does not stand alone on its line,"
                                 " so this reader cannot equate it with a known condition")
            found.append(text)
    return found


def check_ci_green(body, runner, name):
    """`ci-green` fails a fork instead of being skipped (rule 1's exception)."""
    if conditions(body) != ["always()"]:
        raise ValueError(f"{name}: job ci-green must carry `if: always()` alone,"
                         " or a fork skips it and a skipped required check reads as a pass")
    routed = ROUTED.fullmatch(runner or "")
    if not (routed and HOSTED.fullmatch(routed[2])):
        raise ValueError(f"{name}: job ci-green must route a fork to a GitHub-hosted runner"
                         f" through the fork guard ({runner or 'no runs-on'})")
    step = first_step(body)
    if (len(step) != len(REFUSAL_STEP)
            or any(not (want.fullmatch(got) if want is NOTICE else want == got)
                   for want, got in zip(REFUSAL_STEP, step))
            or any(re.match(r"    (continue-on-error|defaults):", line) for line in body)):
        raise ValueError(f"{name}: job ci-green routes a fork to a hosted runner"
                         " but its first step does not fail it with \"needs maintainer import\"")
    return True


def check_job(job, body, name):
    """Return True when the job runs on this repository's own runners."""
    runner = runs_on(body)
    if job == "ci-green":
        return check_ci_green(body, runner, name)
    if runner is not None and HOSTED.fullmatch(runner):
        return False
    if conditions(body) == [GUARD]:
        return True
    raise ValueError(f"{name}: job {job} may run on this repository's runners"
                     f" ({runner or 'no runs-on'}) without the fork guard `if: {GUARD}`")


def check_quoted_key(name, line):
    """Refuse a quoted or explicit key, whose name this reader cannot judge."""
    if QUOTED_KEY.search(line):
        raise ValueError(f"{name}: a quoted or explicit key, which this reader cannot judge: {line.strip()}")


def check_workflow(name, text, public=False, path=None, raw=None):
    """Refuse a rule breach with ValueError; return (jobs, own-runner jobs)."""
    lines = uncommented(text)
    if any("pull_request_target" in line for line in lines):
        raise ValueError(f"{name}: names pull_request_target")
    for line in lines:
        expressions = EXPRESSION.findall(line)
        if line.count("${{") != len(expressions):
            raise ValueError(f"{name}: an expression does not close on its own line: {line.strip()}")
        if re.search(r"\bgithub\s*\[", line) or any(INDEXED.search(inner) for inner in expressions):
            raise ValueError(f"{name}: indexes a context, which this reader cannot judge: {line.strip()}")
        check_quoted_key(name, line)
        if BLOCK_CHECKOUT.search(line):
            raise ValueError(f"{name}: a block scalar on `ref:` or `repository:`,"
                             f" which this reader cannot judge: {line.strip()}")
    # GUARD and FORK read the head repository's name only to compare it.
    if (any(HEAD_REF.search(line.replace(GUARD, "").replace(FORK, "")) for line in lines)
            and any(SECRET.search(line) for line in lines)):
        raise ValueError(f"{name}: checks out a pull request head with secrets")
    root = workflow_root(lines)
    on = triggers(root, name)
    blocks = jobs(lines, name)
    if public:
        reviewed = Path(path) if path is not None else None
        if reviewed in REVIEWED_WORKFLOW_PINS:
            if reviewed.is_symlink() or not reviewed.is_file():
                raise ValueError(f"{name}: reviewed workflow must be a regular file")
            digest = hashlib.sha256(raw if raw is not None else text.encode("utf-8")).hexdigest()
            if digest != REVIEWED_WORKFLOW_PINS[reviewed]:
                raise ValueError(f"{name}: workflow differs from reviewed bytes")
        check_public(name, root, on, blocks, lines, reviewed=reviewed, text=text)
        return len(blocks), 0
    if "ci-green" in blocks and any(line.startswith("defaults:") for line in root):
        raise ValueError(f"{name}: a workflow-level `defaults:` could let ci-green's refusal step fail softly")
    own = 0
    for job, body in blocks.items():
        try:
            own += check_job(job, body, name)
        except ValueError as exc:
            if str(exc).startswith(name):
                raise
            raise ValueError(f"{name}: job {job}: {exc}") from exc
    if own and not on <= TRIGGERS:
        raise ValueError(f"{name}: a workflow with jobs on this repository's runners"
                         f" triggers on {sorted(on - TRIGGERS)}, which the fork guard does not read")
    if "merge_group" in on:
        check_merge_group_trigger(name, workflow_header(lines), on)
    return len(blocks), own


PUBLIC_HOSTED = {"ubuntu-24.04", "ubuntu-24.04-arm", "macos-26", "macos-15"}
CANDIDATE_WORKFLOW = "./.github/workflows/public-ci-candidate.yml"
WORKFLOWS = Path(__file__).resolve().parent.parent / ".github/workflows"
CANDIDATE_PATH = WORKFLOWS / Path(CANDIDATE_WORKFLOW).name
CANARY_WORKFLOW = WORKFLOWS / "ready-pr-metadata-canary.yml"
LABEL_SYNC_WORKFLOW = WORKFLOWS / "labels-sync.yml"
LABEL_SYNC_MAIN_IF = "needs.check-ref.outputs.group == 'labels-sync'"
RELEASE_WORKFLOW = WORKFLOWS / "release.yml"
RELEASE_MAIN_IF = "needs.check-ref.outputs.group == 'release'"
RELEASE_ENVIRONMENT = {
    "name": "release",
    "url": "${{ github.server_url }}/${{ github.repository }}/releases/tag/v${{ needs.assemble.outputs.version }}",
}
RELEASE_NEEDS = {
    "check-ref": None,
    "build-x86_64": "check-ref",
    "build-arm64": "check-ref",
    "install-packages": ["check-ref", "build-x86_64"],
    "install-packages-arm64": ["check-ref", "build-arm64"],
    "assemble": ["check-ref", "build-x86_64", "build-arm64", "install-packages", "install-packages-arm64"],
    "publish": ["check-ref", "assemble"],
}
PR_METADATA_JOB = "pr-metadata"
PR_METADATA_WORKFLOW = f"{PR_METADATA_JOB}.yml"
PR_METADATA_PATH = WORKFLOWS / PR_METADATA_WORKFLOW
PR_METADATA_IF = "always() && (!cancelled() || needs.check-ref.result != 'success')"
PR_METADATA_READ_TOKEN = "          PR_READ_TOKEN: ${{ github.token }}"
PR_METADATA_READ_ENV = {
    "PR_NUMBER": "${{ github.event.pull_request.number }}",
    "PR_READ_TOKEN": "${{ github.token }}",
}
PR_METADATA_TYPES = {"opened", "reopened", "synchronize", "edited", "labeled", "unlabeled",
                     "ready_for_review", "converted_to_draft"}
METADATA_PYTHON = '"$RUNNER_TEMP/pr-metadata-venv/bin/python"'
QUEUE_MESSAGE_IF = "github.event_name == 'merge_group'"
QUEUE_MESSAGE_ENV = {
    "COMMIT": "${{ github.sha }}",
    "BASE": "${{ github.event.merge_group.base_sha }}",
    "REF": "${{ github.ref }}",
}
QUEUE_MESSAGE_COMMAND = (
    f'{METADATA_PYTHON} -I scripts/check-pr-message.py queue-commit --base "$BASE" --ref "$REF" -- "$COMMIT"\n'
)
REVIEWED_WORKFLOW_PINS = {
    CANARY_WORKFLOW: "beb152a42ef031f16601624926548ffb392cdd5b860aab82ee4dbdaf364f98fc",
    LABEL_SYNC_WORKFLOW: "d1c85f0359df51cc978668fcce60a72170a65c50190292b717e85ade9eb572f2",
    RELEASE_WORKFLOW: "d0592a39116fc650321420ffe9b95277f49e98e018a8a3cd4975e230de2ff082",
    PR_METADATA_PATH: "f569578bf04c4366a78400c2aaba28864b118f24ce69e221fd6cf14be86c2970",
}


def public_permissions(body, indent, reviewed_fields=()):
    prefix = " " * indent + "permissions:"
    declarations = [i for i, line in enumerate(body) if line.startswith(prefix)]
    if len(declarations) != 1:
        raise ValueError("public permissions must be explicit and read-only")
    index, = declarations
    raw = value(body[index])
    if raw.startswith("{") and raw.endswith("}"):
        fields = [field.strip() for field in raw[1:-1].split(",")] if raw != "{}" else []
    elif not raw:
        fields = []
        for line in body[index + 1:]:
            if not line.startswith(" " * (indent + 1)):
                break
            fields.append(line.strip())
    else:
        fields = []
    if reviewed_fields:
        if tuple(fields) != reviewed_fields:
            raise ValueError("public permissions must be explicit and read-only or match the exact reviewed scope")
        return
    if raw == "{}":
        return
    if (not fields or len(fields) != len(set(fields))
            or any(not re.fullmatch(r"(?:actions|contents): read", field) for field in fields)):
        raise ValueError("public permissions must be explicit and read-only")


def public_flow_fields(text):
    """Split the supported flat flow maps/lists without treating quoted data as YAML."""
    fields, start, index = [], 0, 0
    quote = None
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\" and quote == '"':
                index += 2
                continue
            if char == quote:
                if quote == "'" and text[index:index + 2] == "''":
                    index += 2
                    continue
                quote = None
        elif text[index:index + 3] == "${{":
            end = text.find("}}", index + 3)
            if end < 0:
                raise ValueError("public YAML has an unreadable expression")
            index = end + 2
            continue
        elif char in "\"'":
            quote = char
        elif char in "{}[]":
            raise ValueError("public YAML does not support nested flow nodes")
        elif char == ",":
            fields.append(text[start:index].strip())
            start = index + 1
        index += 1
    if quote:
        raise ValueError("public YAML has an unreadable quoted scalar")
    fields.append(text[start:].strip())
    return fields


PUBLIC_KEY = re.compile(r"([A-Za-z_][A-Za-z0-9_-]*):(?: (.*))?$")
PUBLIC_JOB_NAME = re.compile(r"""(?P<quote>['"]?)(?P<name>[-A-Za-z0-9_.]+(?: +[-A-Za-z0-9_.]+)*)(?P=quote)""")


def public_scalar(raw):
    if raw.startswith(("&", "*", "!")):
        raise ValueError("public YAML does not support anchors, aliases or tags")
    if raw.startswith(("{", "[")):
        if not raw.endswith("}" if raw[0] == "{" else "]"):
            raise ValueError("public YAML has an unreadable flow node")
        fields = public_flow_fields(raw[1:-1]) if raw[1:-1].strip() else []
        if raw[0] == "[":
            return [public_scalar(field) for field in fields]
        result = {}
        for field in fields:
            match = PUBLIC_KEY.fullmatch(field)
            if match is None or match[1] in result or not match[2]:
                raise ValueError("public YAML requires distinct canonical mapping keys")
            result[match[1]] = public_scalar(match[2])
        return result
    return raw


def public_mapping(lines, indent):
    """Read only canonical block mappings, mapping sequences and flat flow values.

    Literal/folded scalar payloads remain data: shell case arms, heredocs and
    strings naming YAML fields must never become workflow properties.
    """
    result, index = {}, 0
    while index < len(lines):
        line = lines[index]
        if len(line) - len(line.lstrip(" ")) != indent:
            raise ValueError("public YAML requires canonical mapping indentation")
        match = PUBLIC_KEY.fullmatch(line[indent:])
        if match is None or match[1] in result:
            raise ValueError("public YAML requires distinct canonical mapping keys")
        key, raw = match[1], re.sub(r"\s+#.*$", "", match[2] or "").strip()
        end = index + 1
        while end < len(lines) and len(lines[end]) - len(lines[end].lstrip(" ")) > indent:
            end += 1
        nested = lines[index + 1:end]
        if re.fullmatch(r"[|>](?:[-+]?[1-9]?|[1-9][-+]?)", raw):
            result[key] = raw + "\n" + "\n".join(nested)
        elif raw:
            if nested:
                raise ValueError("public YAML does not support continued scalar properties")
            result[key] = public_scalar(raw)
        elif nested and nested[0].startswith(" " * (indent + 2) + "- "):
            result[key] = public_sequence(nested, indent + 2)
        else:
            result[key] = public_mapping(nested, indent + 2) if nested else ""
        index = end
    return result


def public_sequence(lines, indent):
    result, index = [], 0
    prefix = " " * indent + "- "
    while index < len(lines):
        line = lines[index]
        if not line.startswith(prefix) or PUBLIC_KEY.fullmatch(line[len(prefix):]) is None:
            raise ValueError("public YAML requires canonical mapping sequence entries")
        end = index + 1
        while end < len(lines) and len(lines[end]) - len(lines[end].lstrip(" ")) > indent:
            end += 1
        result.append(public_mapping([" " * (indent + 2) + line[len(prefix):], *lines[index + 1:end]], indent + 2))
        index = end
    return result


def check_lowercase_keys(mapping, scope):
    """Refuse workflow syntax keys at one scope that are not canonical lowercase.

    The checks here compare canonical spellings, so any other capitalization is
    refused rather than read. Quoted keys never reach this point: the mapping
    reader refuses them. Run defaults are checked with their scope.
    """
    for key in mapping:
        if key != key.lower():
            raise ValueError(f"{scope} keys must be lowercase: {key}")
    defaults = mapping.get("defaults")
    if isinstance(defaults, dict):
        check_lowercase_keys(defaults, f"{scope} defaults")
        if isinstance(defaults.get("run"), dict):
            check_lowercase_keys(defaults["run"], f"{scope} run defaults")


def workflow_header(lines):
    """The workflow's root mapping, read on both sides of the jobs block."""
    header = public_mapping(workflow_root(lines), 0)
    check_lowercase_keys(header, "workflow")
    return header


def workflow_job(body):
    """One job's mapping from its uncommented body lines.

    Refuses job and step keys that are not lowercase. The shape of `steps` is
    left to `job_steps`, so a job without a readable step list still parses.
    """
    job = public_mapping(body, 4)
    check_lowercase_keys(job, "job")
    steps = job.get("steps")
    for step in steps if isinstance(steps, list) else ():
        if isinstance(step, dict):
            check_lowercase_keys(step, "step")
    return job


def job_steps(job, diagnostic):
    """The job's steps: a nonempty list of mappings, else the caller's diagnostic."""
    steps = job.get("steps")
    if not isinstance(steps, list) or not steps or any(not isinstance(step, dict) for step in steps):
        raise ValueError(diagnostic)
    return steps


def literal_run(step):
    """Return the dedented shell script from a literal `run: |` step mapping."""
    style, _, script = step["run"].partition("\n")
    if style != "|":
        raise ValueError("workflow replay requires a literal run block (run: |)")
    lines = script.split("\n")
    first = next((line for line in lines if line.strip(" ")), "")
    indent = len(first) - len(first.lstrip(" "))
    return "\n".join(line[indent:] for line in lines) + "\n" if first else ""


def check_canonical_keys(name, text):
    """Refuse quoted and explicit keys, and workflow, job and step keys that are not lowercase.

    For readers that pin only part of a workflow, so that a key they do not
    read is still refused as the guard refuses it.
    """
    lines = uncommented(text)
    for line in lines:
        check_quoted_key(name, line)
    workflow_header(lines)
    for body in jobs(lines, name).values():
        workflow_job(body)


def public_expression(expression):
    """Recognize context roots lexically; do not evaluate GitHub expressions."""
    if "\\" in expression:
        raise ValueError("public expressions do not support escapes")
    # Single-quoted expression literals use doubled apostrophes. Their contents
    # are data, while a bare context root can carry the token even through toJSON.
    pieces, index = [], 0
    while index < len(expression):
        if expression[index] == "'":
            match = re.match(r"'(?:[^']|'')*'", expression[index:])
            if match is None:
                raise ValueError("public expressions require closed string literals")
            pieces.append(" ")
            index += len(match[0])
        else:
            pieces.append(expression[index])
            index += 1
    code = "".join(pieces)
    if not code.isascii():
        raise ValueError("public expressions require ASCII identifiers")
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_-]*|[^\s]", code)
    for index, token in enumerate(tokens):
        if token.casefold() != "github" or index > 0 and tokens[index - 1] == ".":
            continue
        following = tokens[index + 1:index + 3]
        if (len(following) == 2 and following[0] == "."
                and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", following[1])
                and following[1].casefold() != "token"):
            continue
        raise ValueError("public PR and reusable code cannot receive an explicit token or whole github context")


def public_context_scalars(node):
    # YAML double-quoted escapes could create an expression marker or context
    # name only after this static reader ran. Decline that representation.
    if isinstance(node, dict):
        for value_ in node.values():
            public_context_scalars(value_)
    elif isinstance(node, list):
        for value_ in node:
            public_context_scalars(value_)
    elif isinstance(node, str) and node.startswith('"') and "\\" in node:
        raise ValueError("public expressions do not support escaped YAML scalars")


def public_bare_if(raw):
    if raw is None:
        return
    if not isinstance(raw, str):
        raise ValueError("public if conditions require a scalar expression")
    if "${{" in raw:
        return  # Every explicit expression was inspected independently.
    if raw.startswith(("|", ">")):
        raw = " ".join(raw.splitlines()[1:]).strip()
    if raw.startswith(("'", '"')):
        if len(raw) < 2 or raw[-1] != raw[0]:
            raise ValueError("public if conditions require a closed YAML scalar")
        raw = raw[1:-1].replace("''", "'") if raw[0] == "'" else raw[1:-1]
    public_expression(raw)


FUSE_TEARDOWN = "teardown"
FUSE_MOUNT_GATE = "no mount or unit may survive this job"
FUSE_OWNERSHIP_GATE = "nothing root-owned may survive in the workspace"
FUSE_SERVER_GATE = "no server may survive this job"
FUSE_FINALIZERS = (FUSE_TEARDOWN, FUSE_MOUNT_GATE, FUSE_OWNERSHIP_GATE, FUSE_SERVER_GATE)
WORKSPACE_GUARD_NAME = "check runner workspace permissions"


def check_fuse_finalizer_order(steps):
    # A later workload could create resources after their teardown or check.
    if tuple(step.get("name") for step in steps[-len(FUSE_FINALIZERS):]) != FUSE_FINALIZERS:
        raise ValueError("FUSE finalizers must follow all workloads in order")


def check_fuse_finalizer_working_directory(lines, job, steps):
    """Refuse a working directory that the finalizers set or inherit.

    The run defaults are read from the workflow root on both sides of the jobs
    block, and from the FUSE job, which must come from `workflow_job`. These
    finalizers invoke scripts relative to the checkout root.
    """
    checkout_steps = (FUSE_TEARDOWN, FUSE_MOUNT_GATE, FUSE_SERVER_GATE)
    run_settings = [step for step in steps if step.get("name") in checkout_steps]
    for scope in (workflow_header(lines), job):
        defaults = scope.get("defaults")
        if isinstance(defaults, dict) and isinstance(defaults.get("run"), dict):
            run_settings.append(defaults["run"])
    if any("working-directory" in settings for settings in run_settings):
        raise ValueError("FUSE finalizers must run from the checkout root")


def check_job_failure_and_shell(job):
    """Refuse a job that softens failures or sets run defaults."""
    if matching_keys(job, "continue-on-error", "defaults"):
        raise ValueError("public jobs cannot soften failures or override the shell")


def check_workflow_shell(header):
    """Refuse a workflow that sets run defaults."""
    if matching_keys(header, "defaults"):
        raise ValueError("public workflows cannot override the shell")


def check_pr_metadata_triggers(header, on):
    trigger = header["on"].get("pull_request") if isinstance(header["on"], dict) else None
    types = trigger.get("types") if isinstance(trigger, dict) else None
    if (on != {"pull_request"} or not isinstance(types, list)
            or not all(isinstance(action, str) for action in types)
            or len(types) != len(PR_METADATA_TYPES) or set(types) != PR_METADATA_TYPES):
        raise ValueError(f"{PR_METADATA_WORKFLOW}: expected all configured pull_request types")
    if set(trigger) != {"types"}:
        raise ValueError(f"{PR_METADATA_WORKFLOW}: pull_request filters can skip required metadata checks")


def check_merge_group_trigger(name, header, on, *, require_in_ci=False):
    """Allow merge_group only in ci.yml with types: [checks_requested], requiring it when asked."""
    if "merge_group" not in on:
        if require_in_ci and name == "ci.yml":
            raise ValueError(f"{name}: merge_group must specify exactly types: [checks_requested]")
        return
    if name != "ci.yml":
        raise ValueError(f"{name}: merge_group is allowed only in ci.yml")
    trigger = header["on"].get("merge_group") if isinstance(header.get("on"), dict) else None
    types = trigger.get("types") if isinstance(trigger, dict) else None
    if (not isinstance(trigger, dict) or set(trigger) != {"types"}
            or types != ["checks_requested"]):
        raise ValueError(f"{name}: merge_group must specify exactly types: [checks_requested]")


def check_ci_triggers(name, header):
    """Require the triggers and filters that start every ci.yml run."""
    triggers = header.get("on")
    fixed = {event: triggers.get(event) for event in CI_TRIGGERS} if isinstance(triggers, dict) else None
    if fixed != CI_TRIGGERS or "workflow_dispatch" not in triggers:
        raise ValueError(f"{name}: triggers must start CI on every pull request, main push, schedule and dispatch")


def is_checkout_action(step):
    """Recognize a checkout action even with mixed case or a subpath."""
    action = step.get("uses")
    return isinstance(action, str) and action.split("@", 1)[0].casefold().split("/")[:2] == ["actions", "checkout"]


def workspace_checkout(step, ref=None):
    """Recognize a checkout with default inputs or an explicit ref and no saved credentials."""
    inputs = {"persist-credentials": "false"}
    if ref is not None:
        inputs["ref"] = ref
    return (
        str(step.get("uses", "")).startswith("actions/checkout@")
        and step.get("with") == inputs
    )


def matching_keys(mapping, *keys):
    """Return which of the named keys the mapping declares.

    The readers refuse workflow keys that are not canonical lowercase before
    these checks run, so only exact spellings are compared.
    """
    return {key for key in mapping if key in keys}


def unconditional_step(step):
    return not matching_keys(step, "if")


def check_ci_inventory(blocks, freshness):
    """Match CI jobs, check names and verdict prerequisites to the worker declaration."""
    groups = freshness["read_worker_groups"](freshness["WORKER_SOURCE"])
    declared = groups["quick"] + groups["full"]
    expected = set(freshness["worker_ids"](declared))
    if set(blocks) != expected | {"ci-green"}:
        raise ValueError("ci.yml: CI worker inventory differs from WORKERS")
    summary = workflow_job(blocks["ci-green"])
    if public_job_name("ci.yml", "ci-green", summary) != "ci-green":
        raise ValueError("ci.yml: effective job name must be ci-green")
    needs = summary.get("needs")
    if (not isinstance(needs, list) or len(needs) != len(expected)
            or not all(isinstance(need, str) for need in needs) or set(needs) != expected):
        raise ValueError("ci.yml: ci-green must need every upstream job")
    for job in expected:
        names = public_job_checks("ci.yml", job, workflow_job(blocks[job]))
        if sorted(names) != sorted(name for name in declared if freshness["worker_id"](name) == job):
            raise ValueError(f"ci.yml: {job}: CI check names must match the declaration")
    return {freshness["worker_id"](name) for name in groups["full"]}


def check_ci_verdict(job, steps, lint):
    """Require the tested checkout, workspace check, workflow guard and verdict in order."""
    if (job.keys() - {"name", "needs", "if", "runs-on", "timeout-minutes", "permissions", "steps"}
            or job.get("runs-on") != "ubuntu-24.04" or job.get("timeout-minutes") != "5"):
        raise ValueError("ci.yml: ci-green job properties differ from the required form")
    if len(steps) != 4 or steps[2] != {
        "name": "check CI workflow",
        "run": "python3 -I scripts/check-fork-guard.py --public",
    }:
        raise ValueError("ci.yml: ci-green must check the workflow in its own step before the verdict")
    checkout, workspace, _, verdict = steps
    if checkout.keys() != {"uses", "with"} or not workspace_checkout(checkout):
        raise ValueError("ci.yml: ci-green must check out the tested commit in the workspace")
    lint_steps = job_steps(lint, "ci.yml: expected lint workspace check")
    lint_guard = next((step.get("run") for step in lint_steps if step.get("name") == WORKSPACE_GUARD_NAME), None)
    if workspace != {"name": WORKSPACE_GUARD_NAME, "run": lint_guard}:
        raise ValueError("ci.yml: ci-green must check workspace permissions after checkout")
    if verdict != {
        "name": "upstream results succeeded",
        "env": {"EVENT": "${{ github.event_name }}", "NEEDS_JSON": "${{ toJSON(needs) }}"},
        "run": "python3 -I scripts/ci-job-results.py aggregate",
    }:
        raise ValueError("ci.yml: ci-green must run the verdict on the actual event and needs")


def check_ci_gate_suites(steps):
    """Require full-history checkout, CI and metadata suites, and the queue commit check."""
    checkout = steps[0]
    if (not unconditional_step(checkout)
            or not str(checkout.get("uses", "")).startswith("actions/checkout@")
            or not isinstance(checkout.get("with"), dict)
            or checkout["with"].get("fetch-depth") != "0"):
        raise ValueError("ci.yml: gates job must check out full history (fetch-depth: 0) unconditionally")
    commands = {step["run"] for step in steps
                if isinstance(step.get("run"), str) and unconditional_step(step)
                and not matching_keys(step, "shell", "working-directory")}
    if "python3 -I scripts/ci-job-results.py --self-test" not in commands:
        raise ValueError("ci.yml: gates job must run the CI verdict self-test unconditionally")
    for suite in ("test-pr-message.py", "test-labels.py", "test-landing-evidence.py"):
        if f"'{METADATA_PYTHON} -I scripts/{suite}'" not in commands:
            raise ValueError(f"ci.yml: gates job must run {suite} unconditionally"
                             " with the default shell and working directory")
    parser_install = next(
        (index for index, step in enumerate(steps)
         if step.get("name") == "Install pinned Markdown parser" and unconditional_step(step)),
        None,
    )
    queue_checks = [
        index for index, step in enumerate(steps)
        if isinstance(step.get("run"), str) and step["run"].startswith("|\n")
        and literal_run(step) == QUEUE_MESSAGE_COMMAND
        and step.get("if") == QUEUE_MESSAGE_IF
        and step.get("env") == QUEUE_MESSAGE_ENV
        and not matching_keys(step, "shell", "working-directory")
    ]
    if parser_install is None or not any(index > parser_install for index in queue_checks):
        raise ValueError("ci.yml: gates job must check the merge queue commit message on merge_group only"
                         " with the default shell and working directory")


def check_step_shell(name, role, step):
    """Require the inherited default shell for a workflow step."""
    if matching_keys(step, "shell"):
        raise ValueError(f"{name}: {role} step must use the default shell")


def check_ref_group_job(name, header, job, steps, *, step_env=None):
    """Require an independent group check with literal shell and scoped inputs."""
    if matching_keys(job, "concurrency"):
        raise ValueError(f"{name}: check-ref job cannot use concurrency")
    if ({"needs", "strategy"} & job.keys() or len(steps) != 1 or "run" not in steps[0]
            or steps[0].get("id") != "ref"
            or job.get("outputs") != {"group": "${{ steps.ref.outputs.group }}"}):
        raise ValueError(f"{name}: expected an independent concurrency group job")
    step, = steps
    check_step_shell(name, "check-ref", step)
    if matching_keys(header, "env") or matching_keys(job, "env") or step.get("env") != step_env:
        raise ValueError(f"{name}: check-ref cannot set env outside its required step bindings")
    run = step["run"]
    if not isinstance(run, str) or not run.startswith("|\n") or "${{" in run:
        raise ValueError(f"{name}: check-ref run cannot include expressions and must be a literal block")


def check_label_sync_job(name, job, steps):
    if job.get("needs") != "check-ref":
        raise ValueError(f"{name}: expected sync to depend only on check-ref")
    if job.get("concurrency") != {
        "group": "${{ needs.check-ref.outputs.group }}",
        "cancel-in-progress": "false",
    }:
        raise ValueError(f"{name}: sync must queue in the concurrency group from check-ref")
    if len(steps) != 2:
        raise ValueError(f"{name}: expected checkout and label sync steps")
    checkout, sync = steps
    if not unconditional_step(checkout):
        raise ValueError(f"{name}: expected an unconditional checkout")
    if not workspace_checkout(checkout, "refs/heads/main"):
        raise ValueError(f"{name}: checkout must use refs/heads/main in the workspace")
    if not unconditional_step(sync):
        raise ValueError(f"{name}: expected an unconditional sync step")
    check_step_shell(name, "sync", sync)
    if matching_keys(sync, "working-directory"):
        raise ValueError(f"{name}: sync step must run in the workspace")
    if "run" not in sync or sync.get("env") != {
        "GH_REPO": "${{ github.repository }}",
        "GH_TOKEN": "${{ github.token }}",
    }:
        raise ValueError(f"{name}: expected the repository and token bindings in the sync environment")


def check_release_workflow(header, on, blocks):
    """Require an input-free manual dispatch and the release jobs in order."""
    if on != {"workflow_dispatch"} or header.get("on") != {"workflow_dispatch": ""}:
        raise ValueError("release.yml: expected only workflow_dispatch without inputs")
    if list(blocks) != list(RELEASE_NEEDS):
        raise ValueError("release.yml: expected the release jobs in order")


def check_release_job(job_id, job, steps):
    """Check the main-only release chain and restrict the approval job."""
    runner = "ubuntu-24.04-arm" if job_id in ("build-arm64", "install-packages-arm64") else "ubuntu-24.04"
    if job.get("runs-on") != runner:
        raise ValueError(f"release.yml: {job_id} expected runner {runner}")
    if job.get("needs") != RELEASE_NEEDS[job_id]:
        raise ValueError("release.yml: expected the release dependencies through check-ref")
    # Only the group from check-ref keeps a run of another branch from replacing a waiting one.
    if job.get("concurrency") != ({"group": "${{ needs.check-ref.outputs.group }}", "cancel-in-progress": "false"}
                                  if job_id == "publish" else None):
        raise ValueError("release.yml: only publish can queue, in the concurrency group from check-ref")
    if matching_keys(job, "strategy"):
        raise ValueError("release.yml: release jobs cannot use a matrix")
    if job_id == "check-ref":
        if job.get("permissions") != {}:
            raise ValueError("release.yml: check-ref permissions must be empty")
        step, = steps
        if not unconditional_step(step) or literal_run(step) != (
            "group=release-other\n"
            'if [ "$GITHUB_REF" = refs/heads/main ]; then\n'
            "  group=release\n"
            "fi\n"
            "printf 'group=%s\\n' \"$group\" >> \"$GITHUB_OUTPUT\"\n"
        ):
            raise ValueError("release.yml: check-ref must use the case-sensitive main comparison")
    if not all(unconditional_step(step) for step in steps):
        raise ValueError("release.yml: release steps must run unconditionally")
    for step in steps:
        check_step_shell(RELEASE_WORKFLOW.name, job_id, step)
    if job_id == "publish":
        if job.get("environment") != RELEASE_ENVIRONMENT:
            raise ValueError("release.yml: publish must use the release environment and release page URL")
        if any(is_checkout_action(step) for step in steps):
            raise ValueError("release.yml: publish cannot check out the repository")


def check_pr_metadata_job(job_id, job, steps):
    if not all(unconditional_step(step) for step in steps):
        raise ValueError(f"{PR_METADATA_WORKFLOW}: steps must run unconditionally")
    if job_id == "check-ref":
        return
    if job.get("name") != PR_METADATA_JOB or job.get("needs") != "check-ref" or "strategy" in job:
        raise ValueError(f"{PR_METADATA_WORKFLOW}: expected {PR_METADATA_JOB} to depend only on check-ref")
    if matching_keys(job, "concurrency") != {"concurrency"} or job.get("concurrency") != {
        "group": "${{ needs.check-ref.outputs.group || "
                 "format('pr-metadata-refusal-{0}-{1}', github.run_id, github.run_attempt) }}",
        "cancel-in-progress": "true",
    }:
        raise ValueError(f"{PR_METADATA_WORKFLOW}: expected the metadata concurrency group from check-ref")
    if len(steps) != 6:
        raise ValueError(f"{PR_METADATA_WORKFLOW}: expected refusal, fetch, checkout, parser install, validation and recheck")
    refuse, fetch, checkout, install, validate, recheck = steps
    if "run" not in refuse or refuse.get("env") != {
        "CHECK_REF_RESULT": "${{ needs.check-ref.result }}",
        "CHECK_REF_GROUP": "${{ needs.check-ref.outputs.group }}",
    }:
        raise ValueError(f"{PR_METADATA_WORKFLOW}: expected refusal of an unsuccessful or missing concurrency group")
    for step, role in ((refuse, "refusal"), (install, "parser install"),
                       (validate, "validation"), (recheck, "recheck")):
        check_step_shell(PR_METADATA_WORKFLOW, role, step)
    if "run" not in install or install.get("name") != "Install pinned Markdown parser":
        raise ValueError(f"{PR_METADATA_WORKFLOW}: expected pinned Markdown parser install")
    if matching_keys(validate, "working-directory"):
        raise ValueError(f"{PR_METADATA_WORKFLOW}: validation step must run in the workspace")
    if ("run" not in validate
            or any("run" not in step or step.get("id") != step_id or step.get("env") != PR_METADATA_READ_ENV
                   for step, step_id in ((fetch, "current"), (recheck, "verify-current")))):
        raise ValueError(f"{PR_METADATA_WORKFLOW}: expected scoped metadata fetch and validation")
    if not workspace_checkout(checkout, "${{ steps.current.outputs.base_sha }}"):
        raise ValueError(f"{PR_METADATA_WORKFLOW}: checkout must use the observed base in the workspace")


def public_job_name(workflow, job, parsed):
    """Return the literal job name, or the job ID when no name is set."""
    diagnostic = f"{workflow}: job {job} requires a canonical literal job name"
    if "name" not in parsed:
        return job
    raw = parsed["name"]
    match = PUBLIC_JOB_NAME.fullmatch(raw) if isinstance(raw, str) else None
    if match is None:
        raise ValueError(diagnostic)
    return match["name"]


def public_job_checks(workflow, job, parsed):
    """Read the check names for a standalone, partitioned or reusable job.

    No public workflow may use another matrix axis: its check names could not be
    compared with those reserved for ci.yml.
    """
    name = public_job_name(workflow, job, parsed)
    if job == "candidate-identity":
        return (f"{name} / verify",)
    if "strategy" not in parsed:
        return (name,)
    strategy = parsed["strategy"]
    matrix = strategy.get("matrix") if isinstance(strategy, dict) else None
    partitions = matrix.get("partition") if isinstance(matrix, dict) else None
    if ("name" in parsed or not isinstance(partitions, list) or not partitions
            or set(matrix) != {"partition"}
            or any(not isinstance(part, str) or not re.fullmatch(r"[1-9][0-9]*", part)
                   for part in partitions)):
        raise ValueError(f"{workflow}: job {job} needs literal partitions for its CI check names")
    return tuple(f"{name} ({part})" for part in partitions)


def check_public(name, root, on, blocks, lines, *, text, reviewed=None):
    """Check a public workflow, retaining the source for literal shell comparisons."""
    header = workflow_header(lines)
    ci = name == "ci.yml"
    metadata = name == PR_METADATA_WORKFLOW
    label_workflow = reviewed == LABEL_SYNC_WORKFLOW
    release_workflow = reviewed == RELEASE_WORKFLOW
    if release_workflow:
        check_release_workflow(header, on, blocks)
    if ci and "gates" not in blocks:
        raise ValueError(f"{name}: expected a gates job")
    if metadata:
        check_pr_metadata_triggers(header, on)
        if set(blocks) != {"check-ref", PR_METADATA_JOB}:
            raise ValueError(f"{name}: expected only the check-ref and {PR_METADATA_JOB} jobs")
    if label_workflow and not {"check-ref", "sync"} <= blocks.keys():
        raise ValueError(f"{name}: expected the check-ref and sync jobs")
    if (metadata or label_workflow or release_workflow) and matching_keys(header, "concurrency"):
        raise ValueError(f"{name}: workflow concurrency can cancel check-ref before it runs")
    check_merge_group_trigger(name, header, on, require_in_ci=True)
    sensitive = bool(on & {"pull_request", "merge_group", "workflow_call"})
    if sensitive:
        public_context_scalars(header)
        # check_pr_metadata_job requires this binding in both read steps.
        # Allow exactly those two occurrences in the pinned workflow.
        scoped_reads = metadata and reviewed == PR_METADATA_PATH and lines.count(PR_METADATA_READ_TOKEN) == 2
        for line in lines:
            if scoped_reads and line == PR_METADATA_READ_TOKEN:
                continue
            for expression in EXPRESSION.findall(line):
                public_expression(expression)
    allowed_triggers = TRIGGERS | {"workflow_call"} | ({"merge_group"} if ci else set())
    if not on <= allowed_triggers:
        raise ValueError("unsupported public workflow trigger")
    if ci:
        check_ci_triggers(name, header)
    if [line for line in root if line.startswith("permissions:")] != ["permissions: {}"]:
        raise ValueError("public workflow permissions must be empty")
    restricted_lines = list(lines)
    if (release_workflow and "    environment:" in blocks["publish"]
            and restricted_lines.count("    environment:") == 1):
        restricted_lines.remove("    environment:")
    if any(re.search(r"\bsecrets\b", line, re.IGNORECASE)
           or re.match(r" *[^#]*\b(?:environment|container|services):", line) for line in restricted_lines):
        raise ValueError("public workflows cannot use secrets, environments, containers or services")
    if ci:
        freshness = run_path(str(Path(__file__).with_name("check-ci-freshness.py")))
        full_workers = check_ci_inventory(blocks, freshness)
    for job, body in blocks.items():
        parsed = workflow_job(body)
        job_name = public_job_name(name, job, parsed)
        if (not (metadata and job == PR_METADATA_JOB)
                and PR_METADATA_JOB in (job.casefold(), job_name.casefold())):
            raise ValueError(f"{name}: {PR_METADATA_JOB} is reserved for {PR_METADATA_WORKFLOW}")
        if sensitive:
            public_context_scalars(parsed)
            public_bare_if(parsed.get("if"))
        label_sync = label_workflow and job == "sync"
        reviewed_fields = ()
        if (reviewed, job) in {(CANARY_WORKFLOW, "sample"), (PR_METADATA_PATH, PR_METADATA_JOB)}:
            reviewed_fields = ("contents: read", "pull-requests: read")
        elif label_sync:
            # Only this byte-pinned main-only job can write issue labels.
            reviewed_fields = ("contents: read", "issues: write")
        elif release_workflow and job == "publish":
            reviewed_fields = ("contents: write", "id-token: write", "attestations: write")
        elif release_workflow and job != "check-ref":
            reviewed_fields = ("contents: read",)
        public_permissions(body, 4, reviewed_fields)
        if job == "candidate-identity":
            if body != ["    permissions: {}", "    uses: " + CANDIDATE_WORKFLOW]:
                raise ValueError("candidate-identity must use the exact relative witness without overrides")
            if ci and job in full_workers:
                raise ValueError("ci.yml: candidate-identity must run on every event")
            continue
        runner = runs_on(body)
        if runner not in PUBLIC_HOSTED:
            raise ValueError("public jobs require a literal standard hosted runner")
        actual_conditions = conditions(body)
        if label_sync:
            if actual_conditions != [LABEL_SYNC_MAIN_IF]:
                raise ValueError(f"{name}: sync must use the main-only condition from check-ref")
        elif release_workflow and job in ("build-x86_64", "build-arm64"):
            if actual_conditions != [RELEASE_MAIN_IF]:
                raise ValueError(f"{name}: build must use the main-only condition from check-ref")
        elif metadata and job == PR_METADATA_JOB:
            if actual_conditions != [PR_METADATA_IF]:
                raise ValueError(f"{name}: {job} must always run after a failed prerequisite and allow cancellation")
        elif ci and job in full_workers:
            if actual_conditions != [freshness["FULL_WORKER_IF"]]:
                raise ValueError(f"{name}: {job} must run except on pull_request")
        elif actual_conditions != (["always()"] if job == "ci-green" else []):
            raise ValueError("public workers must be unconditional and ci-green must always run")
        if ci and job != "ci-green" and "needs" in parsed:
            raise ValueError(f"{name}: {job} must run independently")
        if len([line for line in body if line.startswith("    timeout-minutes:")]) != 1:
            raise ValueError("public jobs require an explicit timeout")
        steps = job_steps(parsed, "public jobs require a nonempty canonical steps sequence")
        if ci and job == "fuse":
            check_fuse_finalizer_working_directory(lines, parsed, steps)
            check_fuse_finalizer_order(steps)
        check_job_failure_and_shell(parsed)
        if ci and job == "ci-green":
            check_ci_verdict(parsed, steps, workflow_job(blocks["lint"]))
        if job == "check-ref" and (release_workflow or metadata or label_workflow):
            raw_ref = workflow_job(jobs(uncommented(text, keep_literal_runs=True), name)[job])
            ref_env = {
                "PR_NUMBER": "${{ github.event.pull_request.number }}",
                "HEAD_SHA": "${{ github.event.pull_request.head.sha }}",
                "BASE_REF": "${{ github.event.pull_request.base.ref }}",
            } if metadata else None
            check_ref_group_job(name, header, raw_ref, raw_ref["steps"], step_env=ref_env)
        if release_workflow:
            check_release_job(job, parsed, steps)
        elif metadata:
            check_pr_metadata_job(job, parsed, steps)
        elif label_workflow and job == "check-ref":
            if not unconditional_step(steps[0]):
                raise ValueError(f"{name}: expected an unconditional check-ref step")
        elif ci and job == "gates":
            raw_steps = job_steps(
                workflow_job(jobs(uncommented(text, keep_literal_runs=True), name)["gates"]),
                "public jobs require a nonempty canonical steps sequence",
            )
            check_ci_gate_suites(raw_steps)
        elif name == "public-ci-candidate.yml" and not all(unconditional_step(step) for step in steps):
            raise ValueError("candidate witness step must run unconditionally")
        if "uses" in parsed:
            raise ValueError("only candidate-identity may call a reusable workflow")
        for step in steps:
            if sensitive:
                public_bare_if(step.get("if"))
            if ("uses" in step) == ("run" in step):
                raise ValueError("public steps require exactly one action or run command")
            if ci and step.get("shell", "bash") != "bash":
                raise ValueError(f"{name}: {job}: CI steps must use the default shell or bash")
            if "uses" in step and (not isinstance(step["uses"], str) or not re.fullmatch(
                    r"[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}", step["uses"])):
                raise ValueError("public actions require a full commit pin")
            soft_failure_keys = matching_keys(step, "continue-on-error")
            if soft_failure_keys and not (
                    soft_failure_keys == {"continue-on-error"}
                    and name == "macos-weekly.yml" and step.get("name") == "report test binary unwind sizes"
                    and step["continue-on-error"] == "true" and isinstance(step.get("run"), str)
                    and "scripts/report-macos-unwind.py" in step["run"]):
                raise ValueError("required public steps cannot soften failures")
            if is_checkout_action(step):
                inputs = step.get("with")
                if isinstance(inputs, dict) and any(key != key.casefold() for key in inputs):
                    raise ValueError("public checkout requires canonical lowercase input keys")
                if not isinstance(inputs, dict) or inputs.get("persist-credentials") != "false":
                    raise ValueError("public checkout must disable persisted credentials")
                if ci and matching_keys(inputs, "ref", "repository", "path"):
                    raise ValueError(f"{name}: {job}: checkout must use the tested commit in the workspace")
        if label_sync:
            check_label_sync_job(name, parsed, steps)
    # Give the FUSE checkout-root check precedence over the defaults refusal.
    check_workflow_shell(header)
    if name == "public-ci-candidate.yml":
        body = blocks.get("verify", [])
        if (on != {"workflow_call"} or set(blocks) != {"verify"}
                or "    permissions: {}" not in body
                or matching_keys(workflow_job(body), "name", "strategy")
                or any(re.match(r" +(?:- )?uses:", line) or "github.token" in line for line in lines)):
            raise ValueError("candidate witness must be a token-free no-checkout reusable job")


def public_self_test():
    """Exercise hosted-workflow rules against accepted and refused fixtures."""
    from tempfile import TemporaryDirectory
    from unittest.mock import patch

    fixture = """name: fixture
on: [pull_request]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions: { contents: read }
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000
        with: { persist-credentials: false }
  ci-green:
    needs: [build]
    if: always()
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions: { contents: read }
    steps:
      - run: true
"""
    cases = 0
    def case(label, text, diagnostic=None, name="fixture.yml"):
        nonlocal cases
        try:
            check_workflow(name, text, public=True)
        except ValueError as exc:
            if diagnostic is None or diagnostic not in str(exc):
                raise RuntimeError(f"{label}: unexpected refusal {exc}") from exc
        else:
            if diagnostic is not None:
                raise RuntimeError(f"{label}: accepted invalid public workflow")
        cases += 1
        print(f"public fork guard self-test: {label} PASS")
    case("read-only hosted", fixture)
    for runner in ("ubuntu-24.04-arm", "macos-15", "macos-26"):
        case(runner, fixture.replace("runs-on: ubuntu-24.04", "runs-on: " + runner))
    for runner in ("[self-hosted, linux]", "[granary]", "${{ matrix.os }}", "ubuntu-24.04-8-cores", "ubuntu-latest"):
        case("runner " + runner, fixture.replace("runs-on: ubuntu-24.04", "runs-on: " + runner), "literal standard hosted")
    for permission in ("write-all", "{ contents: write }", "{ contents: read, id-token: write }"):
        case("permissions " + permission, fixture.replace("{ contents: read }", permission), "explicit and read-only")
    case("missing job permissions", fixture.replace("    permissions: { contents: read }\n", ""), "explicit and read-only")
    case("workflow write permission", fixture.replace("permissions: {}", "permissions: write-all"), "workflow permissions must be empty")
    case("noncanonical workflow permissions key", fixture.replace("permissions: {}", "Permissions: {}", 1),
         "workflow keys must be lowercase: Permissions")
    case("mixed-case duplicate workflow permissions key after jobs", fixture + "Permissions: {}\n",
         "workflow keys must be lowercase: Permissions")
    case("noncanonical job permissions key", fixture.replace("    permissions:", "    Permissions:", 1),
         "job keys must be lowercase: Permissions")
    case("mixed-case duplicate job permissions key",
         fixture.replace("    permissions: { contents: read }\n",
                         "    permissions: { contents: read }\n    Permissions: {}\n", 1),
         "job keys must be lowercase: Permissions")
    case("persist credentials", fixture.replace("persist-credentials: false", "persist-credentials: true"), "disable persisted")
    case("default credentials", fixture.replace("        with: { persist-credentials: false }\n", ""), "disable persisted")
    case("action tag", fixture.replace("@" + "0" * 40, "@v7"), "full commit pin")
    case("missing timeout", fixture.replace("    timeout-minutes: 5\n", ""), "explicit timeout")
    case("conditional worker", fixture.replace("  build:\n", "  build:\n    if: false\n"), "unconditional")
    case("skipped summary", fixture.replace("if: always()", "if: success()"), "unconditional")
    case("soft job", fixture.replace("  build:\n", "  build:\n    continue-on-error: true\n"), "soften failures")
    case("soft step", fixture.replace("      - run: true", "      - run: true\n        continue-on-error: true"), "soften failures")
    case("weekly suite soft failure", fixture.replace("      - run: true", "      - run: true\n        continue-on-error: true"), "soften failures", name="macos-weekly.yml")
    diagnostic = "      - name: report test binary unwind sizes\n        continue-on-error: true\n        run: python3 scripts/report-macos-unwind.py inventory\n"
    case("weekly diagnostic", fixture.replace("      - run: true\n", diagnostic), name="macos-weekly.yml")
    case("workflow shell override",
         fixture.replace("jobs:\n", "defaults:\n  run:\n    shell: sh\njobs:\n", 1),
         "public workflows cannot override the shell")
    for key in ("environment: private", "container: private", "services: {}", "env: { TOKEN: '${{ secrets.DEPLOY }}' }"):
        case(key, fixture.replace("  build:\n", "  build:\n    " + key + "\n"), "cannot use secrets")
    case("explicit PR token", fixture.replace("      - run: true", "      - run: echo '${{ github.token }}'"), "explicit token")
    relative = fixture + "  candidate-identity:\n    permissions: {}\n    uses: " + CANDIDATE_WORKFLOW + "\n"
    case("exact relative witness", relative)
    for suffix in ("@main", "@" + "0" * 40):
        case("lookalike witness " + suffix, relative.replace(CANDIDATE_WORKFLOW, CANDIDATE_WORKFLOW + suffix), "exact relative witness")
    case("witness conditional", relative.replace("  candidate-identity:\n", "  candidate-identity:\n    if: false\n"), "exact relative witness")
    checkout = ("      - uses: actions/checkout@" + "0" * 40 + "\n"
                "        with: { persist-credentials: false }\n")
    unrelated_fuse = fixture.replace("  build:\n", "  fuse:\n").replace("needs: [build]", "needs: [fuse]")
    case("independent hosted FUSE job without CI finalizers", unrelated_fuse, name="independent.yml")
    case("independent hosted FUSE job with a teardown directory",
         unrelated_fuse.replace(checkout, "      - name: teardown\n        working-directory: output\n        run: true\n"),
         name="independent.yml")
    case("flow action tag and default credentials", fixture.replace(checkout,
         "      - { uses: actions/checkout@v7 }\n"), "canonical mapping sequence")
    case("flow pinned checkout default credentials", fixture.replace(checkout,
         "      - { uses: actions/checkout@" + "0" * 40 + " }\n"), "canonical mapping sequence")
    case("flow soft step", fixture.replace("      - run: true\n",
         "      - { run: false, continue-on-error: true }\n"), "canonical mapping sequence")
    case("flow steps list", fixture.replace("    steps:\n      - run: true\n",
         "    steps: [{ run: false, continue-on-error: true }]\n"), "nested flow")
    case("indentless soft step", fixture.replace("    steps:\n      - run: true\n",
         "    steps:\n    - run: false\n      continue-on-error: true\n"), "canonical mapping")
    case("indentless checkout", fixture.replace(checkout,
         "    - uses: actions/checkout@v7\n"), "canonical mapping")
    case("extra sequence indentation", fixture.replace("      - run: true\n",
         "        - run: true\n"), "canonical mapping")
    anchored = fixture.replace("permissions: {}\n", "permissions: {}\nenv:\n  fixture: &danger {run: false, continue-on-error: true}\n", 1)
    case("aliased step", anchored.replace("      - run: true\n", "      - *danger\n"), "anchors, aliases or tags")
    case("merged step", anchored.replace("      - run: true\n", "      - <<: *danger\n"), "anchors, aliases or tags")
    case("anchored steps", fixture.replace("    steps:\n", "    steps: &steps\n", 1), "continued scalar")
    case("anchored flow step and alias", fixture.replace("      - run: true\n",
         "      - &danger { run: false, continue-on-error: true }\n      - *danger\n"), "canonical mapping sequence")
    case("alias sequence entry", fixture.replace("      - run: true\n", "      - *danger\n"), "canonical mapping sequence")
    case("anchored action", fixture.replace("uses: actions/checkout@", "uses: &action actions/checkout@"), "anchors, aliases or tags")
    case("tagged action", fixture.replace("uses: actions/checkout@", "uses: !!str actions/checkout@"), "anchors, aliases or tags")
    case("tagged sequence entry", fixture.replace("      - run: true\n", "      - !!map { run: true }\n"), "canonical mapping sequence")
    case("root merge key", fixture.replace("jobs:\n", "<<: *defaults\njobs:\n"), "canonical mapping keys")
    case("flow merge key", fixture.replace("{ persist-credentials: false }", "{ <<: *defaults, persist-credentials: false }"), "canonical mapping keys")
    case("flow alias input", fixture.replace("{ persist-credentials: false }", "{ persist-credentials: *disabled }"), "anchors, aliases or tags")
    case("flow anchored input", fixture.replace("{ persist-credentials: false }", "{ persist-credentials: &disabled false }"), "anchors, aliases or tags")
    case("flow quoted input key", fixture.replace("{ persist-credentials: false }", "{ 'persist-credentials': false }"), "canonical mapping keys")
    case("duplicate action", fixture.replace("        with: { persist-credentials: false }\n",
         "        uses: other/action@" + "0" * 40 + "\n        with: { persist-credentials: false }\n"), "canonical mapping keys")
    case("duplicate credentials input", fixture.replace("{ persist-credentials: false }",
         "{ persist-credentials: false, persist-credentials: true }"), "canonical mapping keys")
    case("credential text in unrelated input", fixture.replace("{ persist-credentials: false }",
         '{ persist-credentials: true, path: "persist-credentials: false bogus" }'), "disable persisted")
    case("credential text in block input", fixture.replace("        with: { persist-credentials: false }\n",
         '        with:\n          path: "persist-credentials: false bogus"\n          persist-credentials: true\n'), "disable persisted")
    case("flow job", fixture.replace("  build:\n", "  build: { runs-on: ubuntu-24.04 }\n"), "unreadable job declaration")
    case("mapping steps", fixture.replace("    steps:\n      - run: true\n", "    steps: {}\n"), "canonical steps sequence")
    case("scalar steps", fixture.replace("    steps:\n      - run: true\n", "    steps: [echo]\n"), "canonical steps sequence")
    case("empty steps", fixture.replace("    steps:\n      - run: true\n", "    steps: []\n"), "canonical steps sequence")
    case("continued action", fixture.replace("uses: actions/checkout@", "uses: >-\n          actions/checkout@"), "full commit pin")
    named = fixture.replace(checkout, "      - name: checkout\n        uses: actions/checkout@" + "0" * 40 + "\n        with:\n          persist-credentials: false\n")
    case("named checkout with block inputs", named)
    case("quoted commas in flat inputs", fixture.replace("{ persist-credentials: false }",
         '{ persist-credentials: false, path: "comma, colon: *literal &data !tag" }'))
    case("literal YAML-shaped run data", fixture.replace("      - run: true\n",
         "      - run: |\n          uses: actions/checkout@v7\n          <<: *literal\n          continue-on-error: true\n"))
    for spelling in ("Actions/Checkout", "ACTIONS/CHECKOUT", "actions/CHECKOUT"):
        mixed = fixture.replace("actions/checkout@", spelling + "@")
        case("case-variant checkout with disabled credentials " + spelling, mixed)
        case("case-variant checkout with default credentials " + spelling,
             mixed.replace("        with: { persist-credentials: false }\n", ""), "disable persisted")
    for path in ("Actions/Checkout/action", "Actions/Checkout/."):
        case("checkout repository subpath " + path,
             fixture.replace("actions/checkout@", path + "@").replace("        with: { persist-credentials: false }\n", ""), "disable persisted")
    case("case-variant checkout input override", fixture.replace("{ persist-credentials: false }",
         "{ persist-credentials: false, PERSIST-CREDENTIALS: true }"), "canonical lowercase input")

    def context_env(expression):
        return fixture.replace("      - run: true\n",
            "      - run: true\n        env:\n          CONTEXT: " + expression + "\n")
    for expression in ("github", "toJSON(github)", "toJSON(GitHub)", "format('{0}', GITHUB)",
                       "GitHub.Token", "GITHUB.TOKEN", "github . token", "(github).token",
                       "github.*", "fromJSON(toJSON(github)).token"):
        case("sensitive context " + expression, context_env("${{ " + expression + " }}"), "explicit token")
    for expression in ("github['token']", "GitHub['Token']"):
        case("indexed context " + expression, context_env("${{ " + expression + " }}"), "indexes a context")
    for expression in ("contains(toJSON(github), 'token')", "GitHub.Token != ''", "github . token != null",
                       '"GitHub.Token"', "'GitHub.Token'", "GitHub['token']",
                       ">-\n          contains(toJSON(github), 'token')"):
        case("bare if context " + expression, fixture.replace("      - run: true\n",
             "      - run: true\n        if: " + expression + "\n"), "explicit token")
    case("bare indexed lowercase context", fixture.replace("      - run: true\n",
         "      - run: true\n        if: github['token'] != ''\n"), "indexes a context")
    for expression in ("runner.os == 'Linux'", "github.ref == 'refs/heads/main'",
                       '"github.ref == \'refs/heads/main\'"', "'contains(''github.token'', ''github'')'"):
        case("ordinary bare if " + expression, fixture.replace("      - run: true\n",
             "      - run: true\n        if: " + expression + "\n"))
    case("escaped YAML expression marker", context_env('"' + chr(92) + 'u0024{{ toJSON(github) }}"'), "escaped YAML scalars")
    case("escaped YAML context name", context_env('"${{ ' + chr(92) + 'u0067ithub.token }}"'), "do not support escapes")
    for spelling in ("Secrets.DEPLOY", "SECRETS.DEPLOY", "toJSON(SeCrEtS)"):
        case("case-variant secret context " + spelling, context_env("${{ " + spelling + " }}"), "cannot use secrets")
    witness = CANDIDATE_PATH.read_text()
    for expression in ("toJSON(github)", "GitHub.Token"):
        case("reusable witness context " + expression,
             witness.replace("${{ github.event.number }}", "${{ " + expression + " }}"),
             "explicit token", name=CANDIDATE_PATH.name)
    freshness = WORKFLOWS / "ci-freshness.yml"
    case("scheduled scoped read token", freshness.read_text(), name=freshness.name)
    case("quoted context names are data", context_env("${{ format('github.token', 'github') }}"))
    ci = WORKFLOWS / "ci.yml"
    text = ci.read_text()
    case("CI gates run the metadata and label suites", text, name=ci.name)
    test_command = next(line for line in text.splitlines()
                        if line.startswith("      - run: cargo nextest run") and "hash:$PARTITION/2" in line)
    case("Linux tests cannot use a syntax-only shell",
         text.replace(test_command + "\n", test_command + "\n        shell: bash -n {0}\n", 1),
         "CI steps must use the default shell or bash", name=ci.name)
    linux_start, linux_end = job_span(text, "test")
    for key, override in (
            ("ref", "main"), ("repository", "example/other"), ("path", "other")):
        altered = text[linux_start:linux_end].replace(
            "with: { persist-credentials: false }",
            f"with: {{ persist-credentials: false, {key}: {override} }}", 1)
        case(f"Linux CI checkout overrides {key}", text[:linux_start] + altered + text[linux_end:],
             "checkout must use the tested commit in the workspace", name=ci.name)
    case("CI gates job missing", text.replace("  gates:\n", "  other-gates:\n", 1),
         "expected a gates job", name=ci.name)
    case("CI gates job case-variant condition",
         text.replace("  gates:\n", "  gates:\n    If: false\n", 1),
         "job keys must be lowercase: If", name=ci.name)
    case("CI undeclared worker", text + """\
  extra-worker:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions: {}
    steps:
      - run: true
""", "CI worker inventory", name=ci.name)
    full_if = "    if: github.event_name != 'pull_request'"
    for label, replacement in (
            ("worker can skip in queue", full_if.replace("'pull_request'", "'merge_group'") + "\n"),
            ("worker always runs", "    if: always()\n"),
            ("worker has no condition", "")):
        case(label, text.replace(full_if + "\n", replacement, 1), "must run except on pull_request", name=ci.name)
    case("deferred worker depends on another job", text.replace(full_if, full_if + "\n    needs: lint", 1),
         "must run independently", name=ci.name)
    start, _ = job_span(text, "ci-green")
    missing, end = job_span(text, "purity")
    case("CI missing declared worker", text[:missing] + text[end:],
         "CI worker inventory", name=ci.name)
    case("incomplete CI needs", text[:start] + text[start:].replace("needs: [lint, test,", "needs: [test,", 1),
         "ci-green must need every upstream job", name=ci.name)
    case("missing CI needs", text[:start] + re.sub(r"(?m)^    needs: .*\n", "", text[start:], count=1),
         "ci-green must need every upstream job", name=ci.name)
    for label, altered in (
            ("same-count CI needs substitution", "needs: [test, test,"),
            ("duplicate CI need", "needs: [lint, test, test,"),
            ("scalar CI needs", "needs: lint #")):
        case(label, text[:start] + text[start:].replace("needs: [lint, test,", altered, 1),
             "ci-green must need every upstream job", name=ci.name)
    case("mapping in CI needs",
         re.sub(r"(?m)^    needs: \[lint,.*\]$", "    needs:\n" + "      - job: lint\n" * 12,
                text, count=1), "ci-green must need every upstream job", name=ci.name)
    for job, display in (("purity", "ci-green"), ("lint", '"gates"'),
                         ("test", "lint"), ("test", "test"), ("test-macos", '"test (1)"'),
                         ("purity", '"candidate-identity / verify"'), ("fuse", "other")):
        offset, _ = job_span(text, job)
        header_end = text.index("\n", offset) + 1
        case(f"CI {job} cannot publish {display}",
             text[:header_end] + f"    name: {display}\n" + text[header_end:],
             "canonical literal job name" if any(char in display for char in "(/") else "CI check names", name=ci.name)
    case("duplicate matrix check", text.replace("partition: [1, 2]", "partition: [1, 1, 2]", 1),
         "CI check names", name=ci.name)
    for partition, replacement in (
            ("scalar", "partition: 12"), ("empty", "partition: []"),
            ("mapping", "partition:\n          - job: linux"),
            ("nonliteral", "partition: [1, 2, other]"),
            ("extra axis", "partition: [1, 2]\n        other: [3]")):
        case(f"{partition} CI matrix cannot establish check names",
             text.replace("partition: [1, 2]", replacement, 1), "needs literal partitions", name=ci.name)
    case("case-variant metadata name is reserved",
         fixture.replace("  build:\n", "  build:\n    name: PR-METADATA\n", 1),
         "pr-metadata is reserved")
    case("wrong reusable check name", witness.replace("  verify:\n", "  verify:\n    name: lint\n"),
         "candidate witness", name=CANDIDATE_PATH.name)
    case("matrix reusable check", witness.replace(
        "  verify:\n", "  verify:\n    strategy:\n      matrix: { partition: 1 }\n"),
         "candidate witness", name=CANDIDATE_PATH.name)
    freshness = run_path(str(Path(__file__).with_name("check-ci-freshness.py")))
    groups = freshness["read_worker_groups"](freshness["WORKER_SOURCE"])
    quick = tuple(check for check in groups["quick"] if check != "candidate-identity / verify")
    full = groups["full"] + ("candidate-identity / verify",)
    with TemporaryDirectory(prefix="granary-guard-workers-") as directory:
        source = Path(directory) / "ci-job-results.py"
        source.write_text(f"WORKERS = {{'quick': {quick!r}, 'full': {full!r}}}\n")
        with patch.dict(globals(), run_path=lambda _: freshness | {"WORKER_SOURCE": source}):
            case("deferred candidate witness", text, "candidate-identity must run on every event", name=ci.name)
    case("quick worker depends on another job", text.replace("  lint:\n", "  lint:\n    needs: gates\n", 1),
         "lint must run independently", name=ci.name)
    for explicit in ("ci-green", '"ci-green"', "CI-GREEN", "another-check"):
        case(f"CI verdict named {explicit}", text[:start] + text[start:].replace(
            "    if: always()\n", f"    if: always()\n    name: {explicit}\n", 1),
             None if explicit in ("ci-green", '"ci-green"') else "effective job name must be ci-green", name=ci.name)
    for job in ("lint", "gates", "candidate-identity", "ci-green"):
        changed = re.sub(rf"(?m)^  {job}:[^\n]*\n", r"\g<0>    if: false\n", text)
        diagnostic = "exact relative witness" if job == "candidate-identity" else "unconditional"
        if job == "ci-green":
            changed = text[:start] + text[start:].replace("    if: always()\n", "    if: false\n", 1)
        case(f"{job} cannot skip", changed, diagnostic, name=ci.name)
    for label, before, after in (
            ("wrong verdict event", "EVENT: ${{ github.event_name }}", "EVENT: pull_request"),
            ("wrong verdict needs", "NEEDS_JSON: ${{ toJSON(needs) }}", "NEEDS_JSON: '{}'"),
            ("extra verdict environment", "EVENT: ${{ github.event_name }}",
             "EVENT: ${{ github.event_name }}\n          EXTRA: example"),
            ("wrong verdict step name", "name: upstream results succeeded", "name: upstream results"),
            ("softened verdict", "run: python3 -I scripts/ci-job-results.py aggregate",
             "run: python3 -I scripts/ci-job-results.py aggregate || true"),
            ("skipped verdict", "run: python3 -I scripts/ci-job-results.py aggregate",
             "if: false\n        run: python3 -I scripts/ci-job-results.py aggregate")):
        case(label, text[:start] + text[start:].replace(before, after, 1), "actual event and needs", name=ci.name)
    prefix, summary = text[:start], text[start:]
    guard_step = "      - name: check CI workflow\n        run: python3 -I scripts/check-fork-guard.py --public\n"
    verdict_step = summary[summary.index("      - name: upstream results succeeded\n"):]
    for label, altered, diagnostic in (
            ("missing independent guard", summary.replace(guard_step, ""), "ci-green must check the workflow"),
            ("condition on independent guard", summary.replace(guard_step, guard_step + "        if: false\n"),
             "ci-green must check the workflow"),
            ("softened independent guard", summary.replace(guard_step, guard_step + "        continue-on-error: true\n"),
             "ci-green must check the workflow"),
            ("syntax-only guard shell", summary.replace(guard_step, guard_step + "        shell: bash -n {0}\n"),
             "ci-green must check the workflow"),
            ("different guard working directory", summary.replace(guard_step, guard_step + "        working-directory: scripts\n"),
             "ci-green must check the workflow"),
            ("wrong guard step name", summary.replace(guard_step, guard_step.replace("check CI workflow", "check workflow")),
             "ci-green must check the workflow"),
            ("missing --public", summary.replace(guard_step, guard_step.replace(" --public", "")),
             "ci-green must check the workflow"),
            ("syntax-only verdict shell", summary + "        shell: bash -n {0}\n", "actual event and needs"),
            ("softened verdict step", summary + "        continue-on-error: true\n", "actual event and needs"),
            ("different verdict working directory", summary + "        working-directory: scripts\n", "actual event and needs"),
            ("guard moved after verdict", summary.replace(guard_step + verdict_step, verdict_step + guard_step),
             "ci-green must check the workflow"),
            ("extra ci-green step", summary + "      - run: true\n", "ci-green must check the workflow"),
            ("conditional ci-green checkout", summary.replace("        with:", "        if: false\n        with:", 1),
             "ci-green must check out the tested commit"),
            ("ci-green checkout of main", summary.replace("persist-credentials: false", "persist-credentials: false, ref: main", 1),
             "ci-green must check out the tested commit"),
            ("ci-green checkout replaced with run", re.sub(r"(?m)^      - uses: .*", "      - run: true", summary, count=1),
             "ci-green must check out the tested commit"),
            ("ci-green checkout replaced with other action", summary.replace("actions/checkout@", "actions/other@", 1),
             "ci-green must check out the tested commit"),
            ("conditional ci-green workspace check", summary.replace("        run: |\n", "        if: false\n        run: |\n", 1),
             "ci-green must check workspace permissions"),
            ("ci-green workspace check exits early", summary.replace("          set -euo pipefail\n", "          exit 0\n", 1),
             "ci-green must check workspace permissions"),
            ("ci-green job concurrency", summary.replace("    if: always()", "    if: always()\n    concurrency: ci"),
             "ci-green job properties differ"),
            ("ci-green job env", summary.replace("    if: always()", "    if: always()\n    env: { EVENT: push }"),
             "ci-green job properties differ"),
            ("ci-green job continue-on-error", summary.replace("    if: always()", "    if: always()\n    continue-on-error: true"),
             "public jobs cannot soften failures"),
            ("ci-green job defaults", summary.replace("    if: always()", "    if: always()\n    defaults: { run: shell }"),
             "public jobs cannot soften failures"),
            ("ci-green job timeout", summary.replace("    timeout-minutes: 5\n", "    timeout-minutes: 1\n"),
             "ci-green job properties differ"),
            ("ci-green job runner", summary.replace("    runs-on: ubuntu-24.04\n", "    runs-on: macos-26\n"),
             "ci-green job properties differ")):
        if altered == summary:
            raise RuntimeError(f"{label}: mutation did not change ci-green")
        case(label, prefix + altered, diagnostic, name=ci.name)
    case("missing CI verdict self-test", text.replace("      - run: python3 -I scripts/ci-job-results.py --self-test\n", ""),
         "must run the CI verdict self-test", name=ci.name)
    gates_step = f"      - run: '{METADATA_PYTHON} -I scripts/test-labels.py'\n"
    case("CI gates step case-variant condition",
         text.replace(gates_step, gates_step + "        If: false\n", 1),
         "step keys must be lowercase: If", name=ci.name)
    case("CI gates step quoted condition key",
         text.replace(gates_step, gates_step + "        'if': false\n", 1),
         "a quoted or explicit key", name=ci.name)
    for scope, defaults in (("workflow", "Defaults:\n  run:\n    shell: sh\n"),
                            ("workflow defaults", "defaults:\n  Run:\n    shell: sh\n"),
                            ("workflow run defaults", "defaults:\n  run:\n    Shell: sh\n")):
        for place, changed in (("before jobs", text.replace("jobs:\n", defaults + "jobs:\n", 1)),
                               ("after jobs", text + defaults)):
            case(f"CI {scope} case-variant shell {place}", changed,
                 f"{scope} keys must be lowercase", name=ci.name)
    case("FUSE working directory from workflow defaults",
         text.replace("jobs:\n", "defaults:\n  run:\n    working-directory: .github\njobs:\n", 1),
         "FUSE finalizers must run from the checkout root", name=ci.name)
    case("FUSE working directory from job defaults",
         text.replace("  fuse:\n", "  fuse:\n    defaults:\n      run:\n        working-directory: .github\n", 1),
         "FUSE finalizers must run from the checkout root", name=ci.name)
    case("CI workflow default shell", text.replace("jobs:\n", "defaults:\n  run:\n    shell: sh\njobs:\n", 1),
         "public workflows cannot override the shell", name=ci.name)
    case("CI workflow default shell after jobs", text + "defaults:\n  run:\n    shell: sh\n",
         "public workflows cannot override the shell", name=ci.name)
    case("FUSE workflow default working directory after jobs",
         text + "defaults:\n  run:\n    working-directory: .github\n",
         "FUSE finalizers must run from the checkout root", name=ci.name)
    for job in ("gates", "fuse"):
        case(f"CI {job} job default shell",
             text.replace(f"  {job}:\n", f"  {job}:\n    defaults:\n      run:\n        shell: sh\n", 1),
             "public jobs cannot soften failures or override the shell", name=ci.name)
        case(f"CI {job} job case-variant defaults",
             text.replace(f"  {job}:\n", f"  {job}:\n    Defaults:\n      run:\n        shell: sh\n", 1),
             "job keys must be lowercase: Defaults", name=ci.name)
        case(f"CI {job} job case-variant run defaults",
             text.replace(f"  {job}:\n", f"  {job}:\n    defaults:\n      run:\n        Shell: sh\n", 1),
             "job run defaults keys must be lowercase: Shell", name=ci.name)
        case(f"CI {job} job soft failure",
             text.replace(f"  {job}:\n", f"  {job}:\n    continue-on-error: true\n", 1),
             "public jobs cannot soften failures or override the shell", name=ci.name)
        case(f"CI {job} job case-variant soft failure",
             text.replace(f"  {job}:\n", f"  {job}:\n    Continue-on-error: true\n", 1),
             "job keys must be lowercase: Continue-on-error", name=ci.name)
    for suite in ("test-pr-message.py", "test-labels.py", "test-landing-evidence.py"):
        step = f"      - run: '{METADATA_PYTHON} -I scripts/{suite}'\n"
        diagnostic = f"gates job must run {suite} unconditionally"
        case(f"CI gates missing {suite}", text.replace(step, "", 1), diagnostic, name=ci.name)
        case(f"CI gates skip {suite}", text.replace(step, step + "        if: false\n", 1),
             diagnostic, name=ci.name)
        case(f"CI gates override the shell for {suite}", text.replace(step, step + "        shell: bash\n", 1),
             f"{diagnostic} with the default shell", name=ci.name)
        case(f"CI gates override the working directory for {suite}",
             text.replace(step, step + "        working-directory: .github\n", 1),
             f"{diagnostic} with the default shell and working directory", name=ci.name)
        case(f"CI gates soften {suite}",
             text.replace(step, step + "        continue-on-error: true\n", 1),
             "required public steps cannot soften failures", name=ci.name)
        case(f"CI gates soften {suite} with a case-variant key",
             text.replace(step, step + "        Continue-on-error: true\n", 1),
             "step keys must be lowercase: Continue-on-error", name=ci.name)
    queue_step = (
        "      - name: Check merge queue commit message\n"
        "        if: github.event_name == 'merge_group'\n"
        "        env:\n"
        "          COMMIT: ${{ github.sha }}\n"
        "          BASE: ${{ github.event.merge_group.base_sha }}\n"
        "          REF: ${{ github.ref }}\n"
        "        run: |\n"
        f"          {METADATA_PYTHON} -I scripts/check-pr-message.py queue-commit --base \"$BASE\" --ref \"$REF\" -- \"$COMMIT\"\n"
    )
    if queue_step not in text:
        raise RuntimeError("ci.yml gates job is missing the merge queue commit message check step")
    queue_diag = "gates job must check the merge queue commit message on merge_group only"
    case("CI gates missing merge queue commit check", text.replace(queue_step, "", 1),
         queue_diag, name=ci.name)
    case("CI gates unconditional merge queue commit check",
         text.replace(queue_step, queue_step.replace("        if: github.event_name == 'merge_group'\n", "", 1), 1),
         queue_diag, name=ci.name)
    case("CI gates skipped merge queue commit check",
         text.replace(queue_step, queue_step.replace("github.event_name == 'merge_group'", "false", 1), 1),
         queue_diag, name=ci.name)
    case("CI gates pull_request-only merge queue commit check",
         text.replace(queue_step, queue_step.replace("github.event_name == 'merge_group'",
                                                     "github.event_name == 'pull_request'", 1), 1),
         queue_diag, name=ci.name)
    case("CI gates case-variant condition on merge queue commit check",
         text.replace(queue_step, queue_step.replace("        if:", "        If:", 1), 1),
         "step keys must be lowercase: If", name=ci.name)
    for binding, replacement in (
            ("COMMIT: ${{ github.sha }}", "COMMIT: HEAD"),
            ("BASE: ${{ github.event.merge_group.base_sha }}", "BASE: main"),
            ("REF: ${{ github.ref }}", "REF: refs/heads/main")):
        case(f"CI gates altered {binding.split(':', 1)[0]} on merge queue commit check",
             text.replace(queue_step, queue_step.replace(binding, replacement, 1), 1),
             queue_diag, name=ci.name)
    case("CI gates override shell on merge queue commit check",
         text.replace(queue_step, queue_step.replace("        env:\n", "        shell: bash\n        env:\n", 1), 1),
         queue_diag, name=ci.name)
    case("CI gates override working directory on merge queue commit check",
         text.replace(queue_step,
                      queue_step.replace("        env:\n", "        working-directory: .github\n        env:\n", 1), 1),
         queue_diag, name=ci.name)
    case("CI gates soften merge queue commit check",
         text.replace(queue_step,
                      queue_step.replace("        env:\n", "        continue-on-error: true\n        env:\n", 1), 1),
         "required public steps cannot soften failures", name=ci.name)
    case("CI gates comment line with expression before queue command",
         text.replace(
             queue_step,
             queue_step.replace(
                 "        run: |\n",
                 "        run: |\n          # ${{ github.event.merge_group.head_commit.message }}\n", 1,
             ), 1,
         ),
         queue_diag, name=ci.name)
    case("CI gates blank line before queue command",
         text.replace(queue_step, queue_step.replace("        run: |\n", "        run: |\n\n", 1), 1),
         queue_diag, name=ci.name)
    case("CI gates comment line after queue command",
         text.replace(queue_step, queue_step + "          # trailing comment\n", 1),
         queue_diag, name=ci.name)
    for indicator in ("run:  |", "run: \t|", "run:  | # literal"):
        case(f"CI gates queue script preserves comments with {indicator!r}",
             text.replace(queue_step, queue_step.replace("run: |\n", indicator + "\n          # comment\n"), 1),
             queue_diag, name=ci.name)
    gates_start, gates_end = job_span(text, "gates")
    shallow_gates = (text[:gates_start]
                     + text[gates_start:gates_end].replace(", fetch-depth: 0", "", 1)
                     + text[gates_end:])
    case("CI gates checkout without full history", shallow_gates,
         "gates job must check out full history", name=ci.name)
    gates_checkout_with = "        with: { persist-credentials: false, fetch-depth: 0 }\n"
    conditional_gates_checkout = (
        text[:gates_start]
        + text[gates_start:gates_end].replace(gates_checkout_with, "        if: false\n" + gates_checkout_with, 1)
        + text[gates_end:]
    )
    if conditional_gates_checkout == text:
        raise RuntimeError("ci.yml gates checkout mutation did not change workflow")
    case("CI gates conditional checkout", conditional_gates_checkout,
         "gates job must check out full history", name=ci.name)
    case("merge_group in another workflow",
         fixture.replace("on: [pull_request]\n",
                         "on:\n  pull_request:\n  merge_group:\n    types: [checks_requested]\n", 1),
         "merge_group is allowed only in ci.yml")
    case("inline merge_group in another workflow",
         fixture.replace("on: [pull_request]\n", "on: merge_group\n", 1),
         "merge_group is allowed only in ci.yml")
    case("reusable workflow with merge_group",
         witness.replace("on:\n  workflow_call:\n",
                         "on:\n  workflow_call:\n  merge_group:\n    types: [checks_requested]\n", 1),
         "merge_group is allowed only in ci.yml", name=CANDIDATE_PATH.name)
    mg_block = "  merge_group:\n    types: [checks_requested]\n"
    if mg_block not in text:
        raise RuntimeError("ci.yml does not declare merge_group with types: [checks_requested]")
    case("CI merge_group with checks_requested", text, name=ci.name)
    case("CI merge_group removed", text.replace(mg_block, "", 1),
         "merge_group must specify exactly types: [checks_requested]", name=ci.name)
    case("CI merge_group without types", text.replace(mg_block, "  merge_group:\n", 1),
         "merge_group must specify exactly types: [checks_requested]", name=ci.name)
    case("CI merge_group in inline trigger list",
         re.sub(r"(?m)^on:\n(?:  .*\n)+", "on: [pull_request, merge_group]\n", text, count=1),
         "merge_group must specify exactly types: [checks_requested]", name=ci.name)
    for label, replacement in (
            ("other type", "  merge_group:\n    types: [destroyed]\n"),
            ("extra type", "  merge_group:\n    types: [checks_requested, destroyed]\n"),
            ("duplicate type", "  merge_group:\n    types: [checks_requested, checks_requested]\n"),
            ("empty types", "  merge_group:\n    types: []\n"),
            ("extra filter key", "  merge_group:\n    types: [checks_requested]\n    branches: [main]\n"),
            ("case-variant types key", "  merge_group:\n    Types: [checks_requested]\n")):
        case(f"CI merge_group {label}", text.replace(mg_block, replacement, 1),
             "merge_group must specify exactly types: [checks_requested]", name=ci.name)
    trigger_diagnostic = "triggers must start CI on every pull request, main push, schedule and dispatch"
    push = "  push:\n    branches: [main]\n"
    schedule = "  schedule:\n    - cron: '17 9 * * *'\n"
    for label, original, replacement in (
            ("push removed", push, ""),
            ("push branch changed", push, "  push:\n    branches: [topic]\n"),
            ("push path filter", push, push + "    paths-ignore: [docs/**]\n"),
            ("pull_request removed", "  pull_request:\n", ""),
            ("pull_request path filter", "  pull_request:\n", "  pull_request:\n    paths-ignore: [docs/**]\n"),
            ("schedule removed", schedule, ""),
            ("schedule changed", schedule, "  schedule:\n    - cron: '0 0 1 1 *'\n"),
            ("workflow_dispatch renamed", "  workflow_dispatch:", "  workflow_call:")):
        if text.count(original) != 1:
            raise RuntimeError(f"CI trigger fixture is not unique: {label}")
        case(f"CI {label}", text.replace(original, replacement), trigger_diagnostic, name=ci.name)
    case("merge_group-only workflow with explicit token",
         re.sub(r"(?m)^on:\n(?:  .*\n)+", "on:\n" + mg_block, text, count=1)
         .replace("      - run: cargo fmt --check\n", "      - run: echo '${{ github.token }}'\n", 1),
         "explicit token", name=ci.name)
    if cases != 272:
        raise RuntimeError(f"public guard controls missing: {cases}")
    print(f"public fork guard self-test: {cases}/{cases} fixture controls passed")
    production_boundary_self_test()
    public_tree_self_test()
    witness_self_test()
    canary_self_test()
    labels_sync_self_test()
    release_self_test()
    pr_metadata_self_test()


def public_tree_self_test():
    """Exercise required workflow files and reserved check names through the tree guard."""
    from tempfile import TemporaryDirectory
    from unittest.mock import patch

    with TemporaryDirectory(prefix="granary-public-workflows-") as directory:
        root = Path(directory)
        metadata = root / PR_METADATA_WORKFLOW
        witness = root / CANDIDATE_PATH.name
        for source in (PR_METADATA_PATH, CANDIDATE_PATH, WORKFLOWS / "ci.yml"):
            (root / source.name).write_bytes(source.read_bytes())
        foreign = root / "foreign.yml"
        public_job = (
            "    runs-on: ubuntu-24.04\n    permissions: {}\n"
            "    timeout-minutes: 5\n    steps:\n      - run: true\n"
        )
        header = "on: [pull_request]\npermissions: {}\njobs:\n"
        with (patch.dict(REVIEWED_WORKFLOW_PINS, {metadata: REVIEWED_WORKFLOW_PINS[PR_METADATA_PATH]}),
              patch.dict(globals(), {"PR_METADATA_PATH": metadata})):
            check_tree(root, public=True)
            for content, diagnostic in (
                    (header + "  test:\n    name: CI-GREEN\n" + public_job, "CI check name is reserved: ci-green"),
                    (header + "  test:\n    name: lint\n" + public_job, "CI check name is reserved: lint"),
                    (header + "  test:\n    strategy:\n      matrix:\n        partition: [1, 2]\n" + public_job,
                     "CI check name is reserved: test"),
                    (header + "  test:\n" + public_job, "CI check name is reserved: test"),
                    (header + "  test-macos:\n" + public_job, "CI check name is reserved: test-macos"),
                    (header + f"  candidate-identity:\n    permissions: {{}}\n    uses: {CANDIDATE_WORKFLOW}\n",
                     "CI check name is reserved: candidate-identity / verify"),
                    (None, f"{witness.name} is required")):
                if content is None:
                    foreign.unlink()
                    witness.unlink()
                else:
                    foreign.write_text(content)
                try:
                    check_tree(root, public=True)
                except ValueError as exc:
                    if diagnostic not in str(exc):
                        raise RuntimeError(f"expected {diagnostic}, got {exc}") from exc
                else:
                    raise RuntimeError(f"public workflow tree accepted, expected {diagnostic}")
                print(f"public fork guard self-test: {diagnostic} PASS")


def production_boundary_self_test():
    """Verify the public production guard never loads unittest or *-test-support.py helpers."""
    import subprocess
    probe = (
        "import os, runpy, sys\n"
        "opened = []\n"
        "def hook(event, args):\n"
        "    if event == 'open' and isinstance(args[0], (str, bytes)):\n"
        "        path = os.fsdecode(args[0])\n"
        "        base = os.path.basename(path)\n"
        "        if base.endswith('-test-support.py') or base.startswith('test-'):\n"
        "            opened.append(path)\n"
        "sys.addaudithook(hook)\n"
        f"guard = runpy.run_path({str(Path(__file__).resolve())!r})\n"
        "guard['check_tree'](guard['WORKFLOWS'], public=True)\n"
        "loaded = sorted(name for name in sys.modules "
        "if name == 'unittest' or name.startswith('unittest.') "
        "or 'test_support' in name or 'test-support' in name)\n"
        "assert not loaded, f'production guard loaded test modules: {loaded}'\n"
        "assert not opened, f'production guard opened test helpers: {opened}'\n"
    )
    result = subprocess.run([sys.executable, "-I", "-c", probe], capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"production guard boundary check failed: {result.stderr.strip()}")
    print("public fork guard self-test: production guard loads no unittest or test-support helpers PASS")


def canary_self_test():
    text = CANARY_WORKFLOW.read_text()
    changes = (
        ("extra byte", text + "\n"),
        ("dispatch", text.replace("  schedule:", "  workflow_dispatch:", 1)),
        ("wider permission", text.replace("pull-requests: read", "pull-requests: write", 1)),
        ("new step", text.replace("      - name: Sample ready PR metadata",
                                   "      - run: echo extra\n      - name: Sample ready PR metadata", 1)),
        ("different token", text.replace("GITHUB_TOKEN: ${{ github.token }}",
                                          "GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}", 1)),
        ("head checkout", text.replace("ref: ${{ github.sha }}",
                                        "ref: ${{ github.event.pull_request.head.sha }}", 1)),
    )
    reviewed_workflow_self_test(CANARY_WORKFLOW, text, changes)


def labels_sync_self_test():
    workflow = LABEL_SYNC_WORKFLOW
    text = workflow.read_text()
    changes = (
        ("pull request trigger", text.replace("  workflow_dispatch:", "  pull_request:", 1)),
        ("unrestricted dispatch", text.replace(f"    if: {LABEL_SYNC_MAIN_IF}\n", "", 1)),
        ("wider permission", text.replace("contents: read", "contents: write", 1)),
        ("checkout other ref", text.replace("ref: refs/heads/main", "ref: ${{ github.ref }}", 1)),
    )
    reviewed_workflow_self_test(workflow, text, changes)


def release_self_test():
    """Refuse changed bytes or a copy of the release workflow."""
    text = RELEASE_WORKFLOW.read_text()
    reviewed_workflow_self_test(
        RELEASE_WORKFLOW, text, (("changed bytes", text + "\n"),),
        copied_path_diagnostic="public workflows cannot use secrets, environments, containers or services",
    )
    # Leave the write permissions as the only part that another path may not have.
    before, rest = text.replace(f"    if: {RELEASE_MAIN_IF}\n", "").split("    environment:\n", 1)
    copied_workflow_self_test(RELEASE_WORKFLOW, before + rest[rest.index("    permissions:\n"):],
                              "public permissions must be explicit and read-only", label="copied write permissions")


def pr_metadata_self_test():
    text = PR_METADATA_PATH.read_text()
    changes = (
        ("wider permission", text.replace("pull-requests: read", "pull-requests: write", 1)),
        ("different token", text.replace(PR_METADATA_READ_TOKEN, "          PR_READ_TOKEN: ${{ github }}", 1)),
        ("head checkout", text.replace("ref: ${{ steps.current.outputs.base_sha }}",
                                       "ref: ${{ github.event.pull_request.head.sha }}", 1)),
    )
    reviewed_workflow_self_test(PR_METADATA_PATH, text, changes,
                                copied_path_diagnostic="cannot receive an explicit token")

    # Keep the copied job's permission block and replace its token-using steps.
    copied, _, _ = text.rpartition("    steps:\n")
    copied = copied.replace(f"  {PR_METADATA_JOB}:\n    name: {PR_METADATA_JOB}\n",
                            "  metadata-copy:\n", 1)
    copied = copied.replace(f"    if: {PR_METADATA_IF}\n", "", 1)
    copied += "    steps:\n      - run: echo metadata copy\n"
    copy_path = PR_METADATA_PATH.with_name("other.yml")
    check_workflow(copy_path.name, copied.replace("      pull-requests: read\n", "", 1),
                   public=True, path=copy_path)
    copied_workflow_self_test(PR_METADATA_PATH, copied, "public permissions must be explicit and read-only",
                              label="token-free copied path with pull-requests permission")


def reviewed_workflow_self_test(workflow, text, changes, *,
                                copied_path_diagnostic="public permissions must be explicit and read-only"):
    """A scoped permission requires the reviewed bytes at their original path."""
    check_workflow(workflow.name, text, public=True, path=workflow)
    for label, changed in changes:
        if changed == text:
            raise RuntimeError(f"{workflow.name} {label}: mutation did not change workflow")
        try:
            check_workflow(workflow.name, changed, public=True, path=workflow)
        except ValueError as exc:
            if str(exc) != f"{workflow.name}: workflow differs from reviewed bytes":
                raise RuntimeError(f"{workflow.name} {label}: unexpected refusal {exc}") from exc
            print(f"public fork guard self-test: {workflow.name} byte change ({label}) refused PASS")
        else:
            raise RuntimeError(f"{workflow.name} {label}: accepted changed workflow")
    copied_workflow_self_test(workflow, text, copied_path_diagnostic)


def copied_workflow_self_test(workflow, text, diagnostic, *, label="copied path"):
    try:
        check_workflow("other.yml", text, public=True, path=workflow.with_name("other.yml"))
    except ValueError as exc:
        if diagnostic not in str(exc):
            raise RuntimeError(f"{workflow.name} {label}: unexpected refusal {exc}") from exc
        print(f"public fork guard self-test: {workflow.name} {label} refused PASS")
    else:
        raise RuntimeError(f"{workflow.name} {label} accepted")


CANDIDATE_ENV = {
    "PR_NUMBER": "${{ github.event.number }}",
    "MERGE_GROUP_BASE_REF": "${{ github.event.merge_group.base_ref }}",
    "MERGE_GROUP_BASE_SHA": "${{ github.event.merge_group.base_sha }}",
    "MERGE_GROUP_HEAD_REF": "${{ github.event.merge_group.head_ref }}",
    "MERGE_GROUP_HEAD_SHA": "${{ github.event.merge_group.head_sha }}",
}


def witness_script(text, name=CANDIDATE_PATH.name):
    """Return the candidate witness shell script after checking its step wiring."""
    lines = uncommented(text, keep_literal_runs=True)
    workflow_header(lines)
    parsed_jobs = {job: workflow_job(body) for job, body in jobs(lines, name).items()}
    if set(parsed_jobs) != {"verify"}:
        raise ValueError("candidate witness must define only the verify job")
    job = parsed_jobs["verify"]
    if not unconditional_step(job):
        raise ValueError("candidate witness job must run unconditionally")
    step, = job_steps(job, "expected verify step")
    if not unconditional_step(step):
        raise ValueError("candidate witness step must run unconditionally")
    if matching_keys(step, "working-directory"):
        raise ValueError("candidate witness step must not override working-directory")
    if step.get("shell") != "bash":
        raise ValueError("candidate witness step must use bash")
    if step.get("env") != CANDIDATE_ENV:
        raise ValueError(f"unexpected candidate witness env: {step.get('env')!r}")
    return literal_run(step)


def witness_self_test():
    """Replay the candidate check with valid and invalid event identities."""
    import os
    import subprocess
    workflow = CANDIDATE_PATH
    text = workflow.read_text()
    check_workflow(workflow.name, text, public=True)
    script = witness_script(text, workflow.name)
    for label, changed, diagnostic in (
            ("conditional witness step",
             text.replace("        shell: bash\n",
                          "        if: github.event_name != 'merge_group'\n        shell: bash\n", 1),
             "candidate witness step must run unconditionally"),
            ("case-variant witness step condition",
             text.replace("        shell: bash\n",
                          "        If: false\n        shell: bash\n", 1),
             "step keys must be lowercase: If"),
            ("folded witness run block",
             text.replace("        run: |\n", "        run: >\n", 1),
             "literal run block")):
        if changed == text:
            raise RuntimeError(f"{label}: mutation did not change witness workflow")
        try:
            witness_script(changed, workflow.name)
        except ValueError as exc:
            if diagnostic not in str(exc):
                raise RuntimeError(f"{label}: unexpected replay refusal {exc}") from exc
        else:
            raise RuntimeError(f"{label}: witness replay accepted mutated workflow")
        if label != "folded witness run block":
            try:
                check_workflow(workflow.name, changed, public=True)
            except ValueError as exc:
                if diagnostic not in str(exc):
                    raise RuntimeError(f"{label}: unexpected guard refusal {exc}") from exc
            else:
                raise RuntimeError(f"{label}: guard accepted mutated witness workflow")
        print(f"candidate witness self-test: {label} PASS")
    good = dict(GITHUB_EVENT_NAME="pull_request", GITHUB_SHA="a" * 40,
                GITHUB_REF="refs/pull/17/merge", PR_NUMBER="17",
                MERGE_GROUP_BASE_REF="", MERGE_GROUP_BASE_SHA="",
                MERGE_GROUP_HEAD_REF="", MERGE_GROUP_HEAD_SHA="")
    queue_ref = "refs/heads/gh-readonly-queue/main/pr-17-" + "b" * 40
    queue_env = dict(GITHUB_EVENT_NAME="merge_group", GITHUB_REF=queue_ref,
                     MERGE_GROUP_BASE_REF="refs/heads/main", MERGE_GROUP_BASE_SHA="b" * 40,
                     MERGE_GROUP_HEAD_REF=queue_ref, MERGE_GROUP_HEAD_SHA="a" * 40)
    second_queue_ref = "refs/heads/gh-readonly-queue/main/pr-12-889d0210bea36161f5a2372c462e80413188040d"
    second_queue_env = dict(
        GITHUB_EVENT_NAME="merge_group",
        GITHUB_SHA="3eaaaff19d444e4c0687f30e4e52825e4e7bc5d9",
        GITHUB_REF=second_queue_ref,
        MERGE_GROUP_BASE_REF="refs/heads/main",
        MERGE_GROUP_BASE_SHA="889d0210bea36161f5a2372c462e80413188040d",
        MERGE_GROUP_HEAD_REF=second_queue_ref,
        MERGE_GROUP_HEAD_SHA="3eaaaff19d444e4c0687f30e4e52825e4e7bc5d9",
    )
    cases = 0
    for label, changed, diagnostic in (
            ("PR merge identity", {}, None),
            ("PR head ref", {"GITHUB_REF": "refs/pull/17/head"}, "PR merge ref required"),
            ("wrong PR number", {"PR_NUMBER": "18"}, "PR merge ref required"),
            ("missing PR number", {"PR_NUMBER": ""}, "invalid PR number"),
            ("invalid PR number", {"PR_NUMBER": "17;true"}, "invalid PR number"),
            ("zero PR number", {"PR_NUMBER": "0"}, "invalid PR number"),
            ("short SHA", {"GITHUB_SHA": "a" * 39}, "invalid candidate SHA"),
            ("main push", {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main"}, None),
            ("other branch push", {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/topic"}, "main ref required"),
            ("main schedule", {"GITHUB_EVENT_NAME": "schedule", "GITHUB_REF": "refs/heads/main"}, None),
            ("branch dispatch", {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/topic"}, None),
            ("tag dispatch", {"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/tags/v1"}, "branch ref required"),
            *((f"{event} on merge queue ref", {**queue_env, "GITHUB_EVENT_NAME": event},
               "merge queue ref requires merge_group") for event in (
                   "workflow_dispatch", "pull_request", "push", "schedule", "issue_comment")),
            ("main merge queue", queue_env, None),
            ("main merge queue behind another PR", second_queue_env, None),
            ("merge queue wrong base ref", {**queue_env, "MERGE_GROUP_BASE_REF": "refs/heads/other"}, "main base ref required"),
            ("merge queue missing base ref", {**queue_env, "MERGE_GROUP_BASE_REF": ""}, "main base ref required"),
            ("merge queue differing head ref", {**queue_env, "MERGE_GROUP_HEAD_REF": "refs/heads/gh-readonly-queue/main/pr-18-" + "b" * 40}, "merge group head ref mismatch"),
            ("merge queue missing head ref", {**queue_env, "MERGE_GROUP_HEAD_REF": ""}, "merge group head ref mismatch"),
            ("merge queue main ref", {**queue_env, "GITHUB_REF": "refs/heads/main", "MERGE_GROUP_HEAD_REF": "refs/heads/main"}, "main merge queue ref required"),
            ("merge queue bare prefix", {**queue_env, "GITHUB_REF": "refs/heads/gh-readonly-queue/main", "MERGE_GROUP_HEAD_REF": "refs/heads/gh-readonly-queue/main"}, "main merge queue ref required"),
            ("merge queue empty suffix", {**queue_env, "GITHUB_REF": "refs/heads/gh-readonly-queue/main/", "MERGE_GROUP_HEAD_REF": "refs/heads/gh-readonly-queue/main/"}, "main merge queue ref required"),
            ("merge queue other base branch", {**queue_env, "GITHUB_REF": "refs/heads/gh-readonly-queue/other/pr-17-" + "b" * 40, "MERGE_GROUP_HEAD_REF": "refs/heads/gh-readonly-queue/other/pr-17-" + "b" * 40}, "main merge queue ref required"),
            ("merge queue nested ref", {**queue_env, "GITHUB_REF": "refs/heads/gh-readonly-queue/main/nested/pr-17-" + "b" * 40, "MERGE_GROUP_HEAD_REF": "refs/heads/gh-readonly-queue/main/nested/pr-17-" + "b" * 40}, "main merge queue ref required"),
            ("merge queue nested suffix", {**queue_env, "GITHUB_REF": "refs/heads/gh-readonly-queue/main/pr-17-" + "b" * 40 + "/extra", "MERGE_GROUP_HEAD_REF": "refs/heads/gh-readonly-queue/main/pr-17-" + "b" * 40 + "/extra"}, "main merge queue ref required"),
            ("merge queue dotdot ref", {**queue_env, "GITHUB_REF": "refs/heads/gh-readonly-queue/main/pr-17/../other", "MERGE_GROUP_HEAD_REF": "refs/heads/gh-readonly-queue/main/pr-17/../other"}, "main merge queue ref required"),
            ("merge queue trailing slash", {**queue_env, "GITHUB_REF": "refs/heads/gh-readonly-queue/main/pr-17/", "MERGE_GROUP_HEAD_REF": "refs/heads/gh-readonly-queue/main/pr-17/"}, "main merge queue ref required"),
            ("merge queue zero PR number", {**queue_env, "GITHUB_REF": "refs/heads/gh-readonly-queue/main/pr-0-" + "b" * 40, "MERGE_GROUP_HEAD_REF": "refs/heads/gh-readonly-queue/main/pr-0-" + "b" * 40}, "main merge queue ref required"),
            ("merge queue missing base SHA", {**queue_env, "MERGE_GROUP_BASE_SHA": ""}, "invalid merge group base SHA"),
            ("merge queue well-formed wrong base SHA", {**queue_env, "MERGE_GROUP_BASE_SHA": "c" * 40}, "merge group ref base SHA mismatch"),
            ("merge queue base SHA equals head", {**queue_env, "MERGE_GROUP_BASE_SHA": "a" * 40, "GITHUB_REF": "refs/heads/gh-readonly-queue/main/pr-17-" + "a" * 40, "MERGE_GROUP_HEAD_REF": "refs/heads/gh-readonly-queue/main/pr-17-" + "a" * 40}, "merge group base SHA matches head"),
            ("merge queue head SHA mismatch", {**queue_env, "MERGE_GROUP_HEAD_SHA": "c" * 40}, "merge group head SHA mismatch"),
            ("unknown event", {"GITHUB_EVENT_NAME": "issue_comment"}, "unsupported candidate event")):
        result = subprocess.run(["bash", "-c", script], env={**os.environ, **good, **changed},
                                capture_output=True, text=True)
        if (result.returncode != (1 if diagnostic else 0)
                or diagnostic is not None and diagnostic not in result.stderr):
            raise RuntimeError(f"{label}: unexpected witness result {result}")
        cases += 1
        print(f"candidate witness self-test: {label} PASS")
    print(f"candidate witness self-test: {cases}/{cases} controls passed")


def check_tree(root, public=False):
    """Check local workflows and reserve public CI check names for ci.yml."""
    files = sorted([*root.glob("*.yml"), *root.glob("*.yaml")])
    if not files:
        raise ValueError(f"no workflow files under {root}")
    if public:
        for name in (PR_METADATA_WORKFLOW, "ci.yml", CANDIDATE_PATH.name):
            if root / name not in files:
                raise ValueError(f"{name} is required under {root}")
    total = own = 0
    checks = {}
    for path in files:
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"{path.name}: workflow must be a regular file")
        raw = path.read_bytes()
        text = raw.decode("utf-8")
        jobs_, own_ = check_workflow(path.name, text, public, path=path, raw=raw)
        total += jobs_
        own += own_
        if public:
            # A matrix job skipped by its job-level if reports its name without a partition.
            checks[path.name] = {check.casefold()
                                 for job, body in jobs(uncommented(text), path.name).items()
                                 for parsed in (workflow_job(body),)
                                 for check in (*public_job_checks(path.name, job, parsed),
                                               *((public_job_name(path.name, job, parsed),)
                                                 if "strategy" in parsed else ()))}
    if public:
        for name, names in checks.items():
            if name != "ci.yml" and (collision := names & checks["ci.yml"]):
                raise ValueError(f"{name}: CI check name is reserved: {min(collision)}")
    if not public and not own:
        raise ValueError("no job on this repository's runners was found; the reader has gone blind")
    print(f"fork guard: {len(files)} workflows, {total} jobs, {own} on this repository's runners, every one guarded")
    return own


GOOD = f"""\
name: fixture
on:
  push:
    branches: [main]
  pull_request:
jobs:
  build:
    if: {GUARD}
    runs-on: [self-hosted, linux]
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000 # v0
        with: {{ persist-credentials: false }}
  hosted:
    runs-on: ubuntu-24.04
    steps:
      - run: true
  ci-green:
    needs: [build, hosted]
    if: always()
    runs-on: ${{{{ ({GUARD}) && fromJSON('["self-hosted","linux"]') || 'ubuntu-24.04' }}}}
    steps:
      - name: fork pull request needs maintainer import
        env:
          FORK: ${{{{ {FORK} }}}}
        run: |
          if [ "$FORK" != false ]; then
            echo "::error::needs maintainer import"
            exit 1
          fi
      - run: true
"""
GUARD_LINE = f"    if: {GUARD}\n"


def self_test(public=False):
    """Exercise the private runner guard and optionally the public workflow guard."""
    cases = 0

    def case(label, text, refusal, name="fixture.yml"):
        nonlocal cases
        cases += 1
        try:
            check_workflow(name, text)
        except ValueError as exc:
            if refusal is None or refusal not in str(exc):
                raise RuntimeError(f"{label}: wanted {refusal!r}, got refusal {exc}") from exc
        else:
            if refusal is not None:
                raise RuntimeError(f"{label}: wanted refusal {refusal!r}, got acceptance")
        print(f"fork guard self-test: {label} {'refused' if refusal else 'accepted'} PASS")

    unguarded = "may run on this repository's runners"
    case("guarded, hosted and fork-routed jobs", GOOD, None)
    routed = f"({GUARD}) && "
    switch = "(vars.CI_GREEN_SELF_HOSTED == 'true' || github.event_name != 'pull_request') && "
    switched = routed + switch
    switched_good = GOOD.replace(routed, switched)
    routing_refusal = "must route a fork to a GitHub-hosted runner"
    case("fork-routed job with PR-only hosted switch", switched_good, None)
    # Fixed fixture only: Python has the same &&/|| precedence and truthiness
    # for this nonempty array. Exercise routing separately from the whitelist.
    expression = runs_on(jobs(uncommented(switched_good), "fixture.yml")["ci-green"])
    for event in ("pull_request", "push", "schedule", "workflow_dispatch", "merge_group"):
        for variable in ("", "true"):
            for same_repo in ((False, True) if event == "pull_request" else (False,) if event == "merge_group" else (True,)):
                resolved = expression
                head_repo = ("own/repo" if same_repo
                             else "" if event == "merge_group"
                             else "fork/repo")
                for context, literal in (
                    ("github.event.pull_request.head.repo.full_name", head_repo),
                    ("github.repository", "own/repo"),
                    ("github.event_name", event),
                    ("vars.CI_GREEN_SELF_HOSTED", variable),
                ):
                    resolved = resolved.replace(context, repr(literal))
                runner = eval(resolved.replace("&&", " and ").replace("||", " or "),
                              {"__builtins__": {}, "fromJSON": json.loads})
                # GUARD does not read merge_group, so ROUTED would send it to own
                # runners; rule 4 keeps merge_group out of TRIGGERS for own-runner workflows.
                expected = ("ubuntu-24.04" if event == "pull_request" and (not same_repo or variable != "true")
                            else ["self-hosted", "linux"])
                if runner != expected:
                    raise RuntimeError(f"routing {event} same_repo={same_repo} variable={variable!r}: {runner!r}")
                cases += 1
                print(f"fork guard self-test: routing {event} same_repo={same_repo} variable={variable!r} PASS")
    case("PR-only switch with self-hosted fork fallback",
         switched_good.replace("|| 'ubuntu-24.04' }}", "|| 'self-hosted' }}"), routing_refusal)
    case("old bare-variable switch",
         GOOD.replace(routed, routed + "vars.CI_GREEN_SELF_HOSTED == 'true' && "), routing_refusal)
    case("routing OR outside parentheses",
         GOOD.replace(routed, routed + "vars.CI_GREEN_SELF_HOSTED == 'true' || github.event_name != 'pull_request' && "),
         routing_refusal)
    case("variable inside guard can route a fork to self-hosted",
         GOOD.replace(routed, f"({GUARD} || vars.CI_GREEN_SELF_HOSTED == 'true') && "), routing_refusal)
    case("variable before guard",
         GOOD.replace(routed, switch + routed), routing_refusal)
    case("another routing variable",
         switched_good.replace("vars.CI_GREEN_SELF_HOSTED", "vars.X"), routing_refusal)
    case("another routing event",
         switched_good.replace(switch, switch.replace("'pull_request'", "'push'")), routing_refusal)
    case("another routing event operator",
         switched_good.replace(switch, switch.replace("!=", "==")), routing_refusal)
    case("repeated self-hosted switch",
         GOOD.replace(routed, switched + switch), routing_refusal)
    case("changes with bare guard", GOOD.replace("  build:\n", "  changes:\n"), None)
    case("changes without bare guard", GOOD.replace("  build:\n" + GUARD_LINE, "  changes:\n"), unguarded)
    case("self-hosted job without the guard", GOOD.replace(GUARD_LINE, "", 1), unguarded)
    case("label-only runner without the guard",
         GOOD.replace(GUARD_LINE, "", 1).replace("[self-hosted, linux]", "[granary]"), unguarded)
    case("matrix expression runner with the guard",
         GOOD.replace("[self-hosted, linux]", "${{ matrix.os == 'a' && fromJSON('[\"self-hosted\"]') || matrix.os }}"), None)
    case("matrix expression runner without the guard",
         GOOD.replace(GUARD_LINE, "", 1).replace("[self-hosted, linux]", "${{ matrix.os }}"), unguarded)
    case("block-list runner without the guard",
         GOOD.replace(GUARD_LINE, "", 1).replace("runs-on: [self-hosted, linux]", "runs-on:\n      - self-hosted\n      - linux"),
         unguarded)
    case("reusable-workflow call without the guard",
         GOOD.replace(GUARD_LINE, "", 1).replace("    runs-on: [self-hosted, linux]\n", "    uses: ./.github/workflows/x.yml\n"),
         "no runs-on")
    case("guard in ${{ }} form", GOOD.replace(GUARD_LINE, f"    if: ${{{{ {GUARD} }}}}\n", 1), None)
    case("weakened guard", GOOD.replace(GUARD_LINE, "    if: github.event_name != 'pull_request' || true\n", 1), unguarded)
    case("guard joined to another condition",
         GOOD.replace(GUARD_LINE, f"    if: always() && ({GUARD})\n", 1), unguarded)
    case("guard declared twice", GOOD.replace(GUARD_LINE, GUARD_LINE + "    if: always()\n", 1), unguarded)
    case("guard only on a step",
         GOOD.replace(GUARD_LINE, "", 1).replace("      - uses: actions/checkout", f"      - if: {GUARD}\n        uses: actions/checkout", 1),
         unguarded)
    case("guard only in a comment", GOOD.replace(GUARD_LINE, f"    # if: {GUARD}\n", 1), unguarded)
    routed_refusal = "does not fail it with \"needs maintainer import\""
    case("fork-routed job without its refusal step",
         GOOD.replace('            exit 1\n', '            true\n'), routed_refusal)
    case("fork-routed refusal step behind a step if",
         GOOD.replace("        env:\n          FORK:", f"        if: {FORK}\n        env:\n          FORK:"), routed_refusal)
    case("fork-routed job whose hosted branch is self-hosted",
         GOOD.replace("|| 'ubuntu-24.04' }}", "|| 'self-hosted' }}"), "must route a fork to a GitHub-hosted runner")
    alone = "does not stand alone on its line"
    case("guard continued on the next line", GOOD.replace(GUARD_LINE, GUARD_LINE + "      || true\n", 1), alone)
    case("guard as a block scalar", GOOD.replace(GUARD_LINE, f"    if: >-\n      {GUARD}\n", 1), alone)
    skipped = "must carry `if: always()` alone"
    case("ci-green skipped for a fork",
         GOOD.replace("    if: always()\n", "    if: github.event_name != 'pull_request'\n"), skipped)
    case("ci-green carrying the guard", GOOD.replace("    if: always()\n", GUARD_LINE), skipped)
    case("ci-green always() continued", GOOD.replace("    if: always()\n", "    if: always()\n      && false\n"), alone)
    case("ci-green refusal step allowed to fail",
         GOOD.replace("        env:\n          FORK:", "        continue-on-error: true\n        env:\n          FORK:"), routed_refusal)
    case("ci-green allowed to fail", GOOD.replace("    if: always()\n", "    if: always()\n    continue-on-error: true\n"),
         routed_refusal)
    case("ci-green under a workflow default shell", GOOD.replace("jobs:\n", "defaults:\n  run:\n    shell: sh\njobs:\n", 1),
         "workflow-level `defaults:`")
    case("pull_request_target trigger", GOOD.replace("  pull_request:\n", "  pull_request_target:\n"), "names pull_request_target")
    case("pull_request_target in a list", GOOD.replace("on:\n  push:\n    branches: [main]\n  pull_request:\n", "on: [push, pull_request_target]\n"),
         "names pull_request_target")
    case("pull_request_target only in a comment", GOOD.replace("on:\n", "# no pull_request_target here\non:\n"), None)
    head = "        with: { persist-credentials: false, ref: ${{ github.event.pull_request.head.sha }} }\n"
    headed = GOOD.replace("        with: { persist-credentials: false }\n", head)
    case("pull request head checkout without secrets", headed, None)
    case("pull request head checkout with a job secret",
         headed.replace(head, head + "        env:\n          TOKEN: ${{ secrets.DEPLOY }}\n"),
         "checks out a pull request head with secrets")
    case("pull request head checkout with a workflow secret",
         headed.replace("jobs:\n", "env:\n  TOKEN: ${{ secrets.DEPLOY }}\njobs:\n", 1),
         "checks out a pull request head with secrets")
    case("head_ref checkout with secrets inherited",
         GOOD.replace("        with: { persist-credentials: false }\n",
                      "        with:\n          ref: ${{ github.head_ref }}\n    secrets: inherit\n"),
         "checks out a pull request head with secrets")
    case("pull request head checkout with a workflow secret after jobs",
         headed + "env:\n  TOKEN: ${{ secrets.DEPLOY }}\n", "checks out a pull request head with secrets")
    case("pull request head checkout with every secret as JSON",
         headed.replace(head, head + "        env:\n          ALL: ${{ toJSON(secrets) }}\n"),
         "checks out a pull request head with secrets")
    case("pull request head through an env value with secrets",
         GOOD.replace("        with: { persist-credentials: false }\n",
                      "        with: { persist-credentials: false, ref: ${{ env.HEAD }} }\n"
                      "        env:\n          HEAD: ${{ github.event.pull_request.head.sha }}\n"
                      "          TOKEN: ${{ secrets.DEPLOY }}\n"),
         "checks out a pull request head with secrets")
    case("pull request head ref in a block scalar",
         GOOD.replace("        with: { persist-credentials: false }\n",
                      "        with:\n          persist-credentials: false\n          ref: >-\n"
                      "            ${{ github.event.pull_request.head.sha }}\n"),
         "a block scalar on `ref:` or `repository:`")
    case("pull request head by indexed github context",
         headed.replace("github.event.pull_request.head.sha", "github['event']['pull_request']['head']['sha']"),
         "indexes a context")
    case("pull request head by indexed event property",
         headed.replace("github.event.pull_request.head.sha", "github.event['pull_request'].head.sha"),
         "indexes a context")
    case("pull request head read as a whole object with secrets",
         headed.replace(head, head + "        env:\n          TOKEN: ${{ secrets.DEPLOY }}\n")
         .replace("github.event.pull_request.head.sha", "fromJSON(toJSON(github.event.pull_request.head)).sha"),
         "checks out a pull request head with secrets")
    case("a quoted defaults key",
         GOOD.replace("jobs:\n", '"defaults":\n  run:\n    shell: bash\njobs:\n', 1),
         "a quoted or explicit key")
    case("an explicit defaults key",
         GOOD.replace("jobs:\n", '? "defaults"\n: {run: {shell: bash}}\njobs:\n', 1),
         "a quoted or explicit key")
    case("indexed github context in a bare step condition",
         GOOD.replace("      - uses: actions/checkout", "      - if: github['event_name'] == 'push'\n        uses: actions/checkout", 1),
         "indexes a context")
    case("pull request head in an expression split across lines",
         GOOD.replace("        with: { persist-credentials: false }\n",
                      "        with:\n          ref: ${{ github.event.pull_request\n            .head.sha }}\n"),
         "does not close on its own line")
    case("own-runner workflow on a review trigger",
         GOOD.replace("  pull_request:\n", "  pull_request:\n  pull_request_review:\n"), "which the fork guard does not read")
    case("own-runner workflow on workflow_run",
         GOOD.replace("on:\n  push:\n    branches: [main]\n  pull_request:\n", "on: [push, workflow_run]\n"),
         "which the fork guard does not read")
    case("own-runner ci.yml on merge_group",
         GOOD.replace("  pull_request:\n", "  pull_request:\n  merge_group:\n    types: [checks_requested]\n"),
         "which the fork guard does not read", name="ci.yml")
    hosted_only = "name: fixture\non:\n  issue_comment:\njobs:\n  hosted:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: true\n"
    case("hosted-only workflow on another trigger", hosted_only, None)
    hosted_mg = hosted_only.replace("  issue_comment:\n", "  merge_group:\n    types: [checks_requested]\n")
    case("hosted-only ci.yml on merge_group", hosted_mg, None, name="ci.yml")
    case("hosted-only other workflow on merge_group", hosted_mg, "merge_group is allowed only in ci.yml")
    case("hosted-only ci.yml merge_group without types",
         hosted_only.replace("  issue_comment:\n", "  merge_group:\n"),
         "merge_group must specify exactly types: [checks_requested]", name="ci.yml")
    case("hosted-only ci.yml merge_group with other type",
         hosted_mg.replace("checks_requested", "destroyed"),
         "merge_group must specify exactly types: [checks_requested]", name="ci.yml")
    case("no jobs", "name: fixture\non: [push]\njobs:\n", "no jobs")
    case("no trigger list", GOOD.replace("on:\n  push:\n    branches: [main]\n  pull_request:\n", ""), "no single readable `on:`")
    case("unreadable job declaration", GOOD.replace("  hosted:\n", "  hosted: { runs-on: ubuntu-24.04 }\n"),
         "unreadable job declaration")
    case("job declared twice", GOOD + "  build:\n    runs-on: ubuntu-24.04\n", "declared twice")
    if cases != 78:
        raise RuntimeError(f"wrong fixture case count {cases}")

    if public:
        print(f"fork guard self-test: {cases} private fixture controls passed")
        public_self_test()
        return

    # The real tree, each guard removed in turn: every one must refuse, naming its job.
    removed = 0
    for path in sorted(WORKFLOWS.glob("*.yml")):
        text = path.read_text()
        for match in re.finditer(r"(?m)^  ([A-Za-z0-9_-]+):[^\n]*\n((?:    #[^\n]*\n)*)" + re.escape(GUARD_LINE), text):
            removed += 1
            stripped = text[:match.end() - len(GUARD_LINE)] + text[match.end():]
            try:
                check_workflow(path.name, stripped)
            except ValueError as exc:
                if f"job {match[1]} may run on this repository's runners" not in str(exc):
                    raise RuntimeError(f"{path.name} {match[1]}: wrong refusal {exc}") from exc
            else:
                raise RuntimeError(f"{path.name} {match[1]}: guard removed and accepted")
    if removed == 0:
        raise RuntimeError("no guard found to remove in the real workflows")
    print(f"fork guard self-test: {removed} real guards each removed and refused PASS")
    own = check_tree(WORKFLOWS)
    routed = own - removed
    if routed < 1:
        raise RuntimeError("ci-green is not fork-routed")
    print(f"fork guard self-test: {cases} fixture controls + {removed} removed-guard controls passed;"
          f" {routed} fork-routed job(s)")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--public", action="store_true",
                        help="check hosted jobs, including byte-pinned permission exceptions")
    args = parser.parse_args()
    try:
        if args.self_test:
            self_test(args.public)
        else:
            check_tree(WORKFLOWS, args.public)
    except (ValueError, OSError) as exc:
        print(f"fork guard: refused — {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
