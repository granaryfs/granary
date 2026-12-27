#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Test verified FUSE handoff and crash recovery with the packaged add-on."""

import argparse
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import subprocess
import sys
import tempfile

lab = runpy.run_path(str(Path(__file__).with_name("artifact-gateway-lab.py")))
require, run, process, wait_for, identity, own, json_file, sha, file_hash, mount_id = (
    lab[name] for name in ("require", "run", "process", "wait_for", "identity", "own",
                          "json_file", "sha", "file_hash", "mount_id")
)
EDGE, OPERATOR, ASSET = (lab[name] for name in ("EDGE", "OPERATOR", "ASSET"))


@dataclass
class Mounted:
    path: Path
    mount_id: str
    signed_root: str
    daemon: subprocess.Popen


class PinMismatch(RuntimeError):
    pass


@contextmanager
def launch_mount(args, path, candidate, cache, conn, generation):
    require(mount_id(path) is None, "mount source slot is already occupied")
    log = args.results / f"mount-{generation}.log"
    volume, sequence = candidate["volume"], candidate["sequence"]
    with process([args.gran, "mount", volume, path, "--foreground", "--seq", str(sequence),
                  "--root-key", candidate["publisher"], "--cache-dir", cache,
                  "--allow-other", *conn], log) as child:
        current_id = None
        try:
            wait_for(child, lambda: mount_id(path) is not None, log)
            current_id = mount_id(path)
            require(current_id is not None, "mount vanished before readiness")
            root = lab["listening"](
                child, log, rf"pinned volume={re.escape(volume)} seq={sequence} root=(blake3:[0-9a-f]{{64}})",
            )
            yield Mounted(path, current_id, root, child)
        finally:
            # A different publication may now occupy the input path.
            if current_id is not None and mount_id(path) == current_id:
                run("umount", path)


@contextmanager
def bind_verified(source, target, expected, content_sha256):
    if source.signed_root != expected:
        raise PinMismatch("verified mount root differs from the expected signed root")
    require(mount_id(source.path) == source.mount_id, "verified source mount was replaced")
    require(mount_id(target) is None, "serving path already has a bound publication")
    backing = source.path.stat()
    probe, _ = run("sha256sum", source.path / ASSET).decode().split(maxsplit=1)
    require(probe == content_sha256, "verified source probe hash mismatch")
    require(mount_id(source.path) == source.mount_id, "source mount changed during readiness probe")
    with lab["read_only_bind"](source.path, target):
        bound = target.stat()
        require(mount_id(source.path) == source.mount_id
                and (backing.st_dev, backing.st_ino) == (bound.st_dev, bound.st_ino),
                "serving bind does not refer to the verified mount")
        yield


def setup_routes(args, work, bundle, cert, key, targets, receipts, port, sock):
    caddy = lab["install_caddy"](args, work)
    own(key, EDGE, 0o400)
    cert.chmod(0o444)
    config = work / "Caddyfile"
    imports = "\n".join(
        f"import artifact_release {label} {receipts[label]['root']} {target} {sock}"
        for label, target in targets.items()
    )
    config.write_text(f"""{{
    admin off
    auto_https disable_redirects
    servers {{
        protocols h1 h2
    }}
}}
import {bundle / 'share/Caddyfile.release'}
https://localhost:{port} {{
    bind 127.0.0.1
    tls {cert} {key} {{
        protocols tls1.3
    }}
    {imports}
}}
""")
    return [*identity(EDGE), caddy, "run", "--config", config, "--adapter", "caddyfile"]


def lifecycle(args, work, private, bundle, cert, key, conn, receipts, payloads):
    catalog = lab["create_catalog"](work)
    admin = [*identity(OPERATOR), bundle / "bin/granary-artifact-admin"]
    for label, receipt in receipts.items():
        source = work / f"{label}.json"
        json_file(source, receipt, OPERATOR, 0o640)
        run(*admin, "register", catalog, source)

    workers = work / "edge"
    workers.mkdir()
    own(workers, EDGE, 0o700)
    policy, sock = workers / "policy.json", workers / "auth.sock"
    token = secrets.token_hex(32)
    digest = run(*admin, "credential-digest", data=token.encode()).decode().strip()
    json_file(policy, [{"digest": digest, "scopes": ["fleet"], "audiences": ["workers"]}],
              EDGE, 0o600)
    protected = work / "sealed"
    protected.mkdir(mode=0o755)
    targets = {label: protected / label for label in ("a", "b")}
    for target in targets.values():
        target.mkdir()
        (target / "underlay.txt").write_text("fixture underlay sentinel")
        target.chmod(0o000)
    input_path, alternate_path, fresh_path = (private / name for name in ("input", "alternate", "fresh"))
    for path in (input_path, alternate_path, fresh_path):
        path.mkdir(mode=0o000)
    wrong_target = protected / "unbound"
    wrong_target.mkdir(mode=0o000)
    port = lab["local_port"]()
    caddy = setup_routes(args, work, bundle, cert, key, targets, receipts, port, sock)
    environment = {"PATH": os.environ["PATH"], "HOME": str(workers),
                   "XDG_DATA_HOME": str(workers), "XDG_CONFIG_HOME": str(workers)}
    cases = []

    def get(case, release, statuses, *, path=ASSET, expected=None):
        response = run("curl", "--silent", "--show-error", "--max-time", "8", "--noproxy", "*",
                       "--cacert", cert, "--write-out", "\\n%{http_code}", "--config", "-",
                       f"https://localhost:{port}/releases/{release}/{path}",
                       data=f'header = "Authorization: Bearer {token}"\n'.encode())
        body, status = response.rsplit(b"\n", 1)
        require(int(status) in statuses, f"{case} returned {status!r}")
        require(body == (expected if expected is not None else b""), f"{case} returned unexpected bytes")
        cases.append({"case": case, "release": release, "http": int(status),
                      "body_sha256": sha(body) if body else None})

    def serving(read_only, stage):
        return lab["gateway"](bundle, read_only, policy, sock,
                              args.results / f"gateway-{stage}.log", environment)

    a, b = receipts["a"], receipts["b"]
    view_a, view_b = targets["a"], targets["b"]
    hash_a, hash_b = sha(payloads["a"]), sha(payloads["b"])
    edge_log = args.results / "caddy-deployment.log"
    read_only = work / "catalog-ro"
    read_only.mkdir()
    with lab["read_only_bind"](catalog, read_only):
        with ExitStack() as states:
            edge = states.enter_context(process(caddy, edge_log, environment))
            wait_for(edge, lambda: "serving initial configuration" in edge_log.read_text(), edge_log)
            source_a = states.enter_context(
                launch_mount(args, input_path, a, private / "cache-input-a", conn, "initial-a")
            )
            binds_a = states.enter_context(ExitStack())
            binds_a.enter_context(bind_verified(source_a, view_a, a["root"], hash_a))
            auth = states.enter_context(serving(read_only, "first"))
            get("verified A is ready", "a", (200,), expected=payloads["a"])

            run("umount", input_path)
            try:
                with launch_mount(args, input_path, b, private / "cache-contended", conn, "contended"):
                    raise RuntimeError("replacement started while the original daemon held the path")
            except RuntimeError as error:
                if "control endpoint is locked by another daemon" not in str(error):
                    raise
                cases.append({"case": "stock mount refuses replacement while original owns the path"})

            source_b = states.enter_context(
                launch_mount(args, alternate_path, b, private / "cache-alternate", conn, "alternate")
            )
            try:
                with bind_verified(source_b, wrong_target, a["root"], hash_a):
                    raise RuntimeError("wrong signed root was admitted")
            except PinMismatch:
                require(mount_id(wrong_target) is None, "wrong root created an exposed mount")
                cases.append({"case": "independently verified wrong root refused before bind"})

            get("unbound B stays unavailable before readiness", "b", (403, 404))
            states.enter_context(bind_verified(source_b, view_b, b["root"], hash_b))
            get("A's bind survives source detach", "a", (200,), expected=payloads["a"])
            get("B serves its own bytes", "b", (200,), expected=payloads["b"])
            source_a.daemon.kill()
            source_a.daemon.wait(timeout=5)
            get("crashed FUSE daemon keeps A unavailable", "a", (403, 404, 500, 502, 503))
            get("B survives A's FUSE crash", "b", (200,), expected=payloads["b"])
            with launch_mount(args, input_path, b, private / "cache-reused", conn, "reused") as reused:
                require(reused.signed_root == b["root"], "replacement source has the wrong root")
                require(file_hash(input_path / ASSET) == hash_b, "replacement source lacks B bytes")
                get("A stays unavailable after B reuses its source path", "a", (403, 404, 500, 502, 503))

            binds_a.close()
            get("detached A underlay stays private", "a", (403, 404), path="underlay.txt")
            fresh_a = states.enter_context(
                launch_mount(args, fresh_path, a, private / "cache-fresh-a", conn, "fresh-a")
            )
            states.enter_context(bind_verified(fresh_a, view_a, a["root"], hash_a))
            get("reverified A returns after remount", "a", (200,), expected=payloads["a"])
            auth.kill()
            auth.wait(timeout=5)
            get("gateway crash denies A", "a", (502,))
            get("gateway crash denies B", "b", (502,))
            states.enter_context(serving(read_only, "restarted"))
            get("verified A after auth restart", "a", (200,), expected=payloads["a"])
            get("verified B after auth restart", "b", (200,), expected=payloads["b"])
    return cases


def main():
    # The lab hands files to processes running under other UIDs.
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("bundle", "gran", "granary-server", "minio", "caddy", "results"):
        parser.add_argument(f"--{option}", required=True, type=lambda path: Path(path).resolve())
    args = parser.parse_args()
    require(sys.platform == "linux" and os.getuid() == 0, "use a disposable Linux FUSE namespace")
    args.results.mkdir()
    with tempfile.TemporaryDirectory(dir="/run", prefix="gd-") as temp:
        work = Path(temp)
        work.chmod(0o755)
        private = work / "private"
        private.mkdir(0o700)
        bundle = work / "bundle"
        bundle.mkdir()
        run("tar", "-xzf", args.bundle, "-C", bundle)
        admin = bundle / "bin/granary-artifact-admin"
        app_key, verifier = lab["asset_keys"](private)
        cert, key, fingerprint = lab["tls_keys"](work)
        with lab["origin"](args, work, private, cert, key, fingerprint) as conn:
            receipts, payloads = {}, {}
            for sequence, label in enumerate(("a", "b"), 1):
                with ExitStack() as fixture_mount:
                    _, receipts[label], payloads[label], _ = lab["prepare_release"](
                        args, private, work, label, sequence, conn, fixture_mount, app_key, verifier, admin,
                    )
            cases = lifecycle(args, work, private, bundle, cert, key, conn, receipts, payloads)
    results = {
        "linux": os.uname().release,
        "inputs_sha256": {path.name: file_hash(path)
                          for path in (args.bundle, args.gran, args.granary_server, args.minio, args.caddy)},
        "signed_roots": {release: rec["root"] for release, rec in receipts.items()},
        "cases": cases,
    }
    (args.results / "deployment.json").write_text(json.dumps(results, indent=2) + "\n")
    print(f"Verified {len(cases)} pinned deployment cases")


if __name__ == "__main__":
    main()
