#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Test the installed optional artifact package under a disposable systemd PID 1."""

import argparse
from collections import Counter
from contextlib import ExitStack
import grp
import json
import os
from pathlib import Path
import pwd
import runpy
import secrets
import shutil
import signal
import subprocess
import tempfile
import time

lab = runpy.run_path(str(Path(__file__).with_name("artifact-gateway-lab.py")))
run, require, file_hash, sha = (lab[name] for name in ("run", "require", "file_hash", "sha"))
AUTH = "granary-artifact-gateway.service"
EDGE = "granary-artifact-test-caddy.service"
UNITS = Path("/etc/systemd/system")
ETC = Path("/etc/granary/artifacts")
CATALOG = Path("/var/lib/granary-artifacts/catalog")
SLOTS = Path("/run/granary-artifact-views")
BIN = Path("/usr/local/bin")
ASSET = lab["ASSET"]
OPERATOR = 22102


def control(*args):
    subprocess.run(["systemctl", *args], check=True, timeout=120)


def property(unit, field):
    return run("systemctl", "show", "--property", field, "--value", unit).decode().strip()


def unit(release):
    return f"granary-artifact-view@{release}.service"


def until(condition, message):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.04)
    raise RuntimeError(message)


def write_json(path, value, uid=0, gid=0, mode=0o640):
    path.write_text(json.dumps(value) + "\n")
    os.chown(path, uid, gid)
    path.chmod(mode)


def install(args, bundle):
    bundle.mkdir()
    run("tar", "-xzf", args.bundle, "-C", bundle)
    for package in ("granary-artifact-admin", "granary-artifact-gateway", "granary-artifact-view"):
        run("install", "-m", "0755", bundle / "bin" / package, BIN / package)
    for command, binary in (("gran", args.gran), ("caddy", args.caddy)):
        run("install", "-m", "0755", binary, BIN / command)
    for name in (AUTH, unit("")):
        run("install", "-m", "0644", bundle / "share/systemd" / name, UNITS / name)
    run("systemd-sysusers", bundle / "share/systemd/granary-artifact.conf")
    return pwd.getpwnam("granary-artifact").pw_uid, grp.getgrnam("granary-artifact").gr_gid


def setup(args, work, bundle, cert, key, conn, pin, receipts, payloads, serving):
    uid, gid = serving
    (ETC / "views").mkdir(parents=True, mode=0o755)
    CATALOG.mkdir(parents=True)
    for path in (CATALOG, CATALOG / "receipts", CATALOG / "selectors"):
        path.mkdir(exist_ok=True)
        os.chown(path, OPERATOR, gid)
        path.chmod(0o2750 if path != CATALOG else 0o750)
    token = secrets.token_hex(32)
    operator = ["setpriv", "--reuid", str(OPERATOR), "--regid", str(gid), "--clear-groups",
                "--no-new-privs", "--", BIN / "granary-artifact-admin"]
    digest = run(*operator, "credential-digest", data=token.encode()).decode().strip()
    write_json(ETC / "credentials.json", [
        {"digest": digest, "scopes": ["fleet"], "audiences": ["workers"]},
    ], gid=gid)

    receipts["wrong-root"] = receipts["a"] | {
        "id": "wrong-root", "root": receipts["b"]["root"], "origin": "fixture-other-origin",
    }
    for name in ("wrong-probe", "wrong-trust", "occupied"):
        receipts[name] = receipts["a"] | {"id": name}
    receipts["linked-probe"] = receipts["linked-tree"] | {"id": "linked-probe"}
    probes = {}
    for name, payload in payloads.items():
        file = work / f"{name}.probe"
        file.write_bytes(payload)
        probes[name] = run(BIN / "granary-artifact-view", "--digest-file", file).decode().strip()
    for name, receipt in receipts.items():
        file = work / f"{name}.receipt"
        write_json(file, receipt, uid=OPERATOR, gid=gid)
        run(*operator, "register", CATALOG, file)
        write_json(ETC / "views" / f"{name}.json", {
            "origin": receipt["origin"],
            "publisher_key": "ed25519:" + "0" * 64 if name == "wrong-trust" else receipt["publisher"],
            "endpoint": conn[1], "tls_pin": pin,
            "probe": f"linked/{ASSET}" if name == "linked-probe" else ASSET,
            "probe_digest": "blake3:" + "0" * 64 if name in ("wrong-probe", "occupied") else probes[name if name == "b" else "a"],
        })

    port = lab["local_port"]()
    os.chown(key, uid, gid)
    key.chmod(0o400)
    cert.chmod(0o444)
    config = ETC / "Caddyfile.test"
    routes = "\n".join(f"import artifact_systemd_release {name} {receipt['root']}"
                       for name, receipt in receipts.items())
    config.write_text(f"""{{
    admin off
    auto_https disable_redirects
    servers {{
        protocols h1 h2
    }}
}}
import {bundle / 'share/Caddyfile.release'}
import {bundle / 'share/Caddyfile.systemd-release'}
https://localhost:{port} {{
    bind 127.0.0.1
    tls {cert} {key}
    {routes}
}}
""")
    (UNITS / EDGE).write_text(f"""[Unit]
Wants={AUTH}
After={AUTH}

[Service]
User=granary-artifact
Group=granary-artifact
RuntimeDirectory=granary-artifact-test-edge
RuntimeDirectoryMode=0700
Environment=HOME=/run/granary-artifact-test-edge
NoNewPrivileges=yes
ExecStart={BIN / 'caddy'} run --config {config} --adapter caddyfile
""")
    control("daemon-reload")
    run("systemd-analyze", "verify", UNITS / AUTH, UNITS / unit(""), UNITS / EDGE)
    return port, token


def mapped(release, node):
    result = subprocess.run(
        ["findmnt", "--noheadings", "--nocanonicalize", "--output", "ID",
         "--mountpoint", SLOTS / release / node],
        capture_output=True, text=True, timeout=5,
    )
    if not result.stdout and not result.stderr and result.returncode == 1:
        return None
    require(result.returncode == 0, f"mount inspection failed: {result.stderr}")
    mount, = result.stdout.split()
    return mount


def gone(release):
    prefix = str(SLOTS / release) + "/"
    return not any(row.split()[4].startswith(prefix) for row in Path("/proc/self/mountinfo").read_text().splitlines())


def exercise(args, port, token, cert, payloads):
    cases = []

    def http(stage, name, statuses, expected=b"", root_hint=None):
        headers = f'header = "Authorization: Bearer {token}"\n'
        if root_hint is not None:
            headers += f'header = "X-Granary-Serving-Root: {root_hint}"\n'
        output = run("curl", "--silent", "--show-error", "--max-time", "8", "--noproxy", "*",
                     "--cacert", cert, "--write-out", "\\n%{http_code}", "--config", "-",
                     f"https://localhost:{port}/releases/{name}/{ASSET}",
                     data=headers.encode())
        body, code = output.rsplit(b"\n", 1)
        require(int(code) in statuses and body == expected, f"{stage} got HTTP {code!r} ({len(body)} bytes)")
        cases.append({"case": stage, "view": name, "http": int(code),
                      "sha256": sha(body) if body else None})

    protected = CATALOG / "receipts"
    protected.chmod(0o700)
    try:
        run("systemctl", "start", AUTH, ok=False)
        require(property(AUTH, "SubState") != "running", "gateway signaled ready with an unreadable catalog")
    finally:
        control("stop", AUTH)
        protected.chmod(0o2750)
    cases.append({"case": "gateway refuses readiness with an unreadable receipt catalog"})
    control("start", EDGE)
    require(property(AUTH, "SubState") == "running", "gateway dependency did not finish")
    for release in ("a", "b"):
        control("start", unit(release))
        require(property(unit(release), "SubState") == "running", "view didn't signal readiness")
        ready = json.loads((SLOTS / release / "ready.json").read_text())
        require(mapped(release, "published/" + ready["invocation"]) is not None,
                "systemd accepted readiness before bind")
        pid = property(unit(release), "MainPID")
        require(os.readlink(f"/proc/{pid}/ns/mnt") == os.readlink("/proc/1/ns/mnt"),
                "view bind went into a private mount namespace")
        http("initial ready release", release, (200,), payloads[release])

    slot = SLOTS / "a"
    slot.chmod(0o770)
    try:
        http("gateway refuses readiness in a group-writable slot", "a", (503,))
    finally:
        slot.chmod(0o750)
    marker, backup = slot / "ready.json", slot / "fixture-saved-ready"
    marker.rename(backup)
    marker.symlink_to(backup.name)
    try:
        http("gateway refuses a symlinked readiness record", "a", (503,))
    finally:
        marker.unlink()
        backup.rename(marker)

    for name, detail in (("wrong-root", "different volume, sequence, or signed root"),
                         ("wrong-probe", "readiness probe differs"),
                         ("wrong-trust", "outside configured origin or publisher trust"),
                         ("linked-tree", "contains a symlink or special file"),
                         ("linked-probe", "contains a symlink or special file")):
        run("systemctl", "start", unit(name), ok=False)
        logs = run("journalctl", "--no-pager", "-u", unit(name), "-o", "cat").decode()
        require(detail in logs and gone(name), "failed verification did not clean both mounts")
        http("invalid view remains unavailable", name, (503,))

    occupied = SLOTS / "occupied"
    occupied.mkdir(mode=0o750)
    os.chown(occupied, 0, grp.getgrnam("granary-artifact").gr_gid)
    (occupied / "view").mkdir()
    b_ready = json.loads((SLOTS / "b" / "ready.json").read_text())
    run("mount", "--bind", SLOTS / "b/published" / b_ready["invocation"], occupied / "view")
    try:
        original = mapped("occupied", "view")
        http("pre-existing foreign mount stays unavailable before start", "occupied", (503,))
        http("client-supplied origin path cannot replace the verified route",
             "a", (200,), payloads["a"], root_hint=occupied / "view")
        run("systemctl", "start", unit("occupied"), ok=False)
        http("pre-existing foreign mount stays unavailable after failed start", "occupied", (503,))
        require(original is not None and mapped("occupied", "view") == original,
                "failed startup detached a mount it did not own")
    finally:
        run("umount", occupied / "view")
    cases.append({"case": "failed startup preserves an occupied foreign bind"})

    previous = property(unit("a"), "InvocationID")
    control("restart", unit("a"))
    ready = json.loads((SLOTS / "a" / "ready.json").read_text())
    require(ready["invocation"] != previous and mapped("a", "published/" + ready["invocation"]),
            "restart did not verify a new invocation")
    http("restarted signed A", "a", (200,), payloads["a"])
    http("B remains available after restarting A", "b", (200,), payloads["b"])

    supervisor = property(unit("a"), "MainPID")
    children = Path(f"/proc/{supervisor}/task/{supervisor}/children").read_text().split()
    require(len(children) == 1, "expected a single mount daemon")
    os.kill(int(children[0]), signal.SIGKILL)
    until(lambda: property(unit("a"), "ActiveState") == "failed" and gone("a"),
          "FUSE crash left an exposed or stale mount")
    http("A stays unavailable after its FUSE daemon dies", "a", (503,))
    http("B survives A failing", "b", (200,), payloads["b"])

    control("restart", unit("a"))
    control("kill", "--kill-whom=main", "--signal=KILL", unit("a"))
    until(lambda: property(unit("a"), "ActiveState") == "failed" and gone("a"),
          "ExecStopPost left a stale mount after supervisor crash")
    http("A unavailable after supervisor is killed", "a", (503,))
    control("restart", unit("a"))
    http("verified A recovers after supervisor crash", "a", (200,), payloads["a"])

    control("stop", AUTH)
    http("gateway loss denies the mounted release", "b", (502,))
    control("start", AUTH)
    old = property(AUTH, "MainPID")
    control("kill", "--kill-whom=main", "--signal=KILL", AUTH)
    until(lambda: property(AUTH, "MainPID") not in (old, "0")
          and property(AUTH, "SubState") == "running", "authorization gateway failed to restart")
    http("automatically restarted gateway serves the verified release", "b", (200,), payloads["b"])
    control("stop", unit("b"), unit("a"))
    require(gone("a") and gone("b"), "normal stop left an artifact mount")
    cases.append({"case": "normal stop removes both serving binds and FUSE mounts"})
    return cases


def main():
    # The lab hands files to processes running under other UIDs.
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for item in ("bundle", "gran", "granary-server", "minio", "caddy", "results"):
        parser.add_argument(f"--{item}", required=True, type=lambda arg: Path(arg).resolve())
    args = parser.parse_args()
    require(os.getuid() == 0 and Path("/proc/1/comm").read_text().strip() == "systemd",
            "boot a disposable test container with systemd as PID 1")
    require(any(Path(marker).exists() for marker in ("/run/.containerenv", "/.dockerenv")),
            "use a disposable container, since the lab installs temporary system files")
    protected = [ETC, CATALOG, BIN / "gran", BIN / "caddy", BIN / "granary-artifact-view"]
    require(all(not path.exists() for path in protected), "use a fresh disposable container")
    args.results.mkdir()
    with tempfile.TemporaryDirectory(dir="/run", prefix="gas-") as temp:
        work = Path(temp)
        work.chmod(0o755)
        private = work / "private"
        private.mkdir(0o700)
        bundle = work / "bundle"
        serving = install(args, bundle)
        seed, verifier = private / "asset-key.pem", private / "asset.pub"
        run("openssl", "genpkey", "-algorithm", "Ed25519", "-out", seed)
        run("openssl", "pkey", "-in", seed, "-pubout", "-out", verifier)
        cert, key, pin = lab["tls_keys"](work)
        with lab["origin"](args, work, private, cert, key, pin) as conn:
            receipts, payloads = {}, {}
            for sequence, name in enumerate(("a", "b"), 1):
                with ExitStack() as release:
                    _, receipts[name], payloads[name], _ = lab["prepare_release"](
                        args, private, work, name, sequence, conn, release,
                        seed, verifier, BIN / "granary-artifact-admin",
                    )
            linked = private / "linked-stage"
            target = linked / "target"
            target.mkdir(parents=True)
            (linked / ASSET).write_bytes(payloads["a"])
            (target / ASSET).write_bytes(payloads["a"])
            (linked / "linked").symlink_to("target")
            raw = run(args.gran, "publish", private / "writer", linked, "artifact-releases",
                      "--publish-mode", "legacy-server", "--key-seed", private / "publisher",
                      "--json", "--expect-root", lab["previous_root"](args.results, 3), *conn)
            report, = [json.loads(line) for line in raw.splitlines() if line.startswith(b'{"schema_version"')]
            require(report["outcome"] == "landed" and report["completion"]["seq"] == 3,
                    "fixture with symlink did not land")
            receipts["linked-tree"] = receipts["a"] | {
                "id": "linked-tree", "sequence": 3, "root": report["completion"]["id"],
            }
            try:
                port, token = setup(args, work, bundle, cert, key, conn, pin, receipts, payloads, serving)
                cases = exercise(args, port, token, cert, payloads)
            finally:
                run("systemctl", "stop", EDGE, AUTH, *(unit(n) for n in receipts))
                journal = run("journalctl", "--no-pager", "-u", EDGE, "-u", AUTH,
                              *(part for n in receipts for part in ("-u", unit(n))))
                (args.results / "units.journal").write_bytes(journal)

    result = {
        "systemd": run("systemctl", "--version").decode().splitlines()[0],
        "linux": os.uname().release,
        "inputs_sha256": {p.name: file_hash(p)
                          for p in (args.bundle, args.gran, args.granary_server, args.caddy, args.minio)},
        "cases": cases,
    }
    (args.results / "systemd.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"Verified {len(cases)} installed service cases: {dict(Counter(c.get('http') for c in cases))}")


if __name__ == "__main__":
    main()
