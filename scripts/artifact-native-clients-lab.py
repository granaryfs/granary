#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Qualify stock Nix and APT over packaged artifact gateway TLS routes."""

import argparse
import base64
import binascii
import io
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
import json
import os
from pathlib import Path
import runpy
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

lab = runpy.run_path(str(Path(__file__).with_name("artifact-gateway-lab.py")))
run, require, identity, own, process, wait_for, json_file, file_hash, sha, clear_stale_socket = (
    lab[name] for name in ("run", "require", "identity", "own", "process", "wait_for",
                          "json_file", "file_hash", "sha", "clear_stale_socket")
)
EDGE, OPERATOR = lab["EDGE"], lab["OPERATOR"]
PACKAGE = "granary-adapter-fixture"
DEB = f"pool/{PACKAGE}.deb"
# The publisher's qualified client and its path-info command, argv::path_info.
QUALIFIED_NIX = "nix (Nix) 2.34.6"
PATH_INFO = ("path-info", "--json", "--json-format", "2", "--recursive")
STORE_DIR = "/nix/store"
# A well-formed key that signed nothing in either cache.
UNTRUSTED_KEY = "untrusted-1:" + base64.b64encode(bytes(range(32))).decode()


def command(args, *, env=None, cwd=None, ok=True):
    result = subprocess.run(args, env=env, cwd=cwd, capture_output=True, timeout=120)
    if ok:
        require(result.returncode == 0, f"{args[0]} failed: {result.stderr.decode(errors='replace')}")
    else:
        require(result.returncode != 0 and b"403" in result.stderr,
                f"{args[0]} expected HTTP denial: {result.stderr.decode(errors='replace')}")
    return result.stdout


def nix_copy(args, url, work, store_path, trusted, env, cert=None, token=None, *, ok=True):
    work.mkdir(mode=0o700)
    root = work / "root"
    root.mkdir()
    netrc = work / "netrc"
    netrc.write_text(f"machine localhost login granary password {token}\n" if token else "")
    netrc.chmod(0o600)
    settings = ("experimental-features = nix-command\nbuild-users-group =\n"
                "substituters =\nrequire-sigs = true\n"
                f"trusted-public-keys = {trusted}\nnetrc-file = {netrc}\n")
    if cert:
        settings += f"ssl-cert-file = {cert}\n"
    config = env | {"NIX_CONFIG": settings, "XDG_CACHE_HOME": str(work / "cache")}
    store = f"local?root={root}"
    command([args.nix, "copy", "--from", url, "--to", store, store_path], env=config, ok=ok)
    if not ok:
        result = subprocess.run([args.nix, "path-info", "--store", store, store_path],
                                env=config, capture_output=True, timeout=30)
        require(result.returncode != 0, "refused Nix output registered in the destination")
        return None
    command([args.nix, "store", "verify", "--store", store, "--recursive", "--sigs-needed", "1",
             store_path], env=config)
    closure = closure_records(command([args.nix, *PATH_INFO, "--store", store, store_path],
                                      env=config))
    require(store_path.removeprefix(f"{STORE_DIR}/") in closure
            and all(info["signatures"] for info in closure.values()),
            "Nix closure lacks a signed path")
    return {"paths": len(closure), "closure_sha256": sha(json.dumps(closure, sort_keys=True).encode())}


def closure_records(answer):
    """Read a path-info answer in the publisher's format 2 schema, keyed by store basename."""
    document = json.loads(answer)
    require(isinstance(document, dict) and document.get("version") == 2
            and document.get("storeDir") == STORE_DIR and isinstance(document.get("info"), dict),
            "path-info answer is not format 2 over /nix/store")
    closure = {}
    for name, info in document["info"].items():
        require(isinstance(info, dict) and info.get("version") == 2
                and info.get("storeDir") == STORE_DIR, f"path-info record {name} is not valid")
        closure[name] = {"narHash": info["narHash"], "narSize": info["narSize"],
                         "references": sorted(info["references"]), "ca": info.get("ca"),
                         "signatures": sorted(info.get("signatures") or [])}
    return closure


def nix_check(args, cache, answer, root, key, env, *extra, ok=True):
    """Run the publisher's planning and cache checks on a staged cache.

    The checker gets the environment the lab's own Nix commands use, so the
    publisher's dry run and staging see the same Nix settings. A refusal
    must exit with status 1, the checker's refusal status; any other
    status, a stop by signal included, fails the lab, and the caller then
    requires the expected diagnostic.
    """
    result = subprocess.run([args.nix_check, "--cache", cache, "--path-info", answer,
                             "--root", root, "--trusted-public-key", key, *extra],
                            env=env, capture_output=True, timeout=600)
    detail = result.stderr.decode(errors="replace").strip()
    require(result.returncode == (0 if ok else 1),
            f"Nix closure check exited {result.returncode}: {detail or 'accepted'}")
    return json.loads(result.stdout) if ok else detail


def nix_config(env):
    """The settings every lab Nix command and the checker run with."""
    return env | {"NIX_CONFIG": "experimental-features = nix-command\nsubstituters =\n"}


def publisher_preflight(args, private, name):
    """Checker flags that run the publisher's dry run and staging, and the roots directory."""
    roots = private / f"roots-{name}"
    roots.mkdir(mode=0o700)
    return roots, ("--nix-bin", args.nix.parent, "--roots-dir", roots,
                   "--stage-dir", private / f"stage-{name}")


def stage_nix_release(args, private, label, store_path, key, env):
    """Stage a cache as the publisher does, then check it with the publisher's checks.

    The checker also runs the publisher's own dry run and staging on the
    candidate, requires both to plan the descriptor of the lab's path-info
    answer, and finishes the cache as the publisher does after nix copy.
    """
    config = nix_config(env)
    answer = private / f"path-info-{label}.json"
    answer.write_bytes(command([args.nix, *PATH_INFO, store_path], env=config))
    cache = private / f"nix-cache-{label}"
    cache.mkdir(mode=0o700)
    command([args.nix, "copy", "--to", f"{cache.as_uri()}?compression=none", store_path],
            env=config)
    roots, preflight = publisher_preflight(args, private, label)
    accepted = nix_check(args, cache, answer, store_path, key, config, *preflight,
                         "--write-descriptor")
    require(accepted.get("preflight_descriptor_id") == accepted["descriptor_id"],
            "the publisher's dry run planned another closure than the lab's path-info answer")
    require(accepted.get("staged_object_count") == len(closure_records(answer.read_bytes())),
            "the publisher's staging restaged another closure than the lab's path-info answer")
    require(not any(roots.iterdir()), "the publisher's preflight left a GC root")
    return cache, answer, accepted


def refused_reserved_name(args, private, env):
    """Check that a signed, hash-matching closure the publisher's staging refuses is refused.

    The fixture holds lib/.gran-meta, a name with the reserved .gran prefix.
    It is input-addressed, as content-addressed objects are another case, and
    signed with a key made for this run, so only staging can refuse it.
    """
    config = nix_config(env)
    secret = private / "reserved-name.sk"
    secret.write_bytes(command([args.nix, "key", "generate-secret", "--key-name",
                                "granary-lab-reserved-1"], env=config))
    secret.chmod(0o600)
    key = subprocess.run([args.nix, "key", "convert-secret-to-public"], input=secret.read_bytes(),
                         env=config, capture_output=True, timeout=30, check=True).stdout
    key = key.decode().strip()
    # An input-addressed object made by Nix's own builtin unpacker, so the
    # build needs no shell or tools from outside the qualified client.
    fixture = private / "gran-meta-fixture.tar"
    with tarfile.open(fixture, "w") as archive:
        directory = tarfile.TarInfo("fixture")
        directory.type, directory.mode = tarfile.DIRTYPE, 0o755
        archive.addfile(directory)
        meta = tarfile.TarInfo("fixture/.gran-meta")
        meta.size, meta.mode = len(b"reserved\n"), 0o644
        archive.addfile(meta, io.BytesIO(b"reserved\n"))
    source = command([args.nix, "store", "add", "--mode", "flat", fixture], env=config)
    expression = (
        'derivation { name = "gran-meta-fixture"; system = "builtin"; '
        'builder = "builtin:unpack-channel"; channelName = "lib"; '
        f'src = builtins.storePath "{source.decode().strip()}"; }}'
    )
    # The lab runs as root without the build users group, as nix_copy does.
    build = config | {"NIX_CONFIG": config["NIX_CONFIG"] + "build-users-group =\n"}
    store_path = command([args.nix, "build", "--impure", "--no-link", "--print-out-paths",
                          "--expr", expression], env=build).decode().strip()
    command([args.nix, "store", "sign", "--key-file", secret, store_path], env=config)
    answer = private / "path-info-reserved-name.json"
    answer.write_bytes(command([args.nix, *PATH_INFO, store_path], env=config))
    cache = private / "nix-cache-reserved-name"
    cache.mkdir(mode=0o700)
    command([args.nix, "copy", "--to", f"{cache.as_uri()}?compression=none", store_path],
            env=config)
    nix_check(args, cache, answer, store_path, key, config, "--write-descriptor")
    (cache / "granary-closure.json").unlink()
    roots, preflight = publisher_preflight(args, private, "reserved-name")
    detail = nix_check(args, cache, answer, store_path, key, config, *preflight,
                       "--write-descriptor", ok=False)
    require(detail.endswith("bad name: name starts with reserved prefix '.gran'")
            and "publisher staging: staging refused: 1 problem(s); " in detail
            and '"lib/.gran-meta"' in detail,
            f"the reserved name was refused for another reason: {detail}")
    require(not (cache / "granary-closure.json").exists(),
            "the descriptor was written for a closure the publisher refuses")
    require(not any(roots.iterdir()), "the publisher's preflight left a GC root")
    return {"store_path": store_path, "refused": detail}


def refused_nix_releases(args, private, staged, key, env):
    """Check that the publisher's checks refuse broken copies of the staged caches."""
    def root_narinfo(cache, store_path):
        return cache / (store_path.removeprefix(f"{STORE_DIR}/").split("-", 1)[0] + ".narinfo")

    def drop_dependency(cache, store_path):
        dependencies = sorted(set(cache.glob("*.narinfo")) - {root_narinfo(cache, store_path)})
        require(dependencies, "pilot candidate has no dependency to remove")
        dependencies[0].unlink()

    signer = key.split(":", 1)[0]

    def signature_bytes(encoded):
        """Decode a Sig value as the publisher does, or return None where it ignores it."""
        data = encoded.split("=", 1)[0]
        try:
            raw = base64.b64decode(data + "=" * (-len(data) % 4), validate=True)
        except binascii.Error:
            return None
        return raw if len(raw) == 64 else None

    def tamper_signatures(cache, store_path):
        # The untampered cache was accepted, so one of the trusted signer's
        # signatures verifies; corrupt every one the publisher would try.
        narinfo = root_narinfo(cache, store_path)
        lines = narinfo.read_text().splitlines()
        tampered = 0
        for index, line in enumerate(lines):
            name, _, encoded = line.removeprefix("Sig: ").partition(":")
            raw = signature_bytes(encoded) if line.startswith("Sig: ") and name == signer else None
            if raw is not None:
                raw = bytearray(raw)
                raw[0] ^= 1
                lines[index] = f"Sig: {name}:{base64.b64encode(raw).decode()}"
                tampered += 1
        require(tampered, f"{narinfo.name} has no signature by {signer} to tamper")
        narinfo.write_text("\n".join(lines) + "\n")

    def unchanged(cache, store_path):
        pass

    def bind_to(other_cache):
        # Only the descriptor differs, so its problem is the only one and no
        # narinfo problem can push it out of the bounded diagnostics.
        def change(cache, store_path):
            shutil.copyfile(other_cache / "granary-closure.json", cache / "granary-closure.json")
        return change

    refused = {}
    for label, other in (("a", "b"), ("b", "a")):
        cache, answer, store_path = staged[label]
        other_cache = staged[other][0]
        cases = {
            "missing-dependency": (drop_dependency, key, "missing file"),
            "invalid-signature": (tamper_signatures, key, "no valid trusted signature"),
            "untrusted-key": (unchanged, UNTRUSTED_KEY, "no valid trusted signature"),
            "wrong-root-binding": (bind_to(other_cache), key,
                                   'release refused: 1 problem(s); "granary-closure.json": '),
        }
        refused[label] = {}
        for case, (change, trusted, reason) in cases.items():
            copy = private / f"refused-{label}-{case}"
            shutil.copytree(cache, copy)
            change(copy, store_path)
            detail = nix_check(args, copy, answer, store_path, trusted, nix_config(env), ok=False)
            require(reason in detail, f"{case} refused for another reason: {detail}")
            refused[label][case] = detail
    return refused


def apt_repository(private, arch, sequence, keyhome):
    tree = private / f"deb-{sequence}"
    control = tree / "DEBIAN/control"
    control.parent.mkdir(parents=True)
    version = f"{sequence}.0"
    control.write_text(
        f"Package: {PACKAGE}\nVersion: {version}\nArchitecture: {arch}\n"
        "Maintainer: Fixture <fixture@example.invalid>\nDescription: Disposable test package\n"
    )
    asset = tree / "usr/share/granary-fixture/release"
    asset.parent.mkdir(parents=True)
    asset.write_text(f"release {sequence}\n")
    repo = private / f"apt-{sequence}"
    package = repo / DEB
    package.parent.mkdir(parents=True)
    run("dpkg-deb", "--build", "--root-owner-group", tree, package)
    dist = repo / "dists/stable"
    relative = f"main/binary-{arch}/Packages"
    index = dist / relative
    index.parent.mkdir(parents=True)
    package_hash = file_hash(package)
    index.write_text(control.read_text() + f"Filename: {DEB}\nSize: {package.stat().st_size}\n"
                     f"SHA256: {package_hash}\n\n")
    index_hash = file_hash(index)
    by_hash = index.parent / "by-hash/SHA256" / index_hash
    by_hash.parent.mkdir(parents=True)
    by_hash.write_bytes(index.read_bytes())
    now = datetime.now(timezone.utc)
    release = dist / "Release"
    release.write_text(
        "Origin: Granary fixture\nLabel: Granary fixture\nSuite: stable\nCodename: stable\n"
        f"Architectures: {arch}\nComponents: main\nAcquire-By-Hash: yes\n"
        f"Date: {format_datetime(now, usegmt=True)}\n"
        f"Valid-Until: {format_datetime(now + timedelta(days=1), usegmt=True)}\n"
        f"SHA256:\n {index_hash} {index.stat().st_size} {relative}\n"
    )
    run("gpg", "--homedir", keyhome, "--batch", "--output", dist / "InRelease",
        "--clearsign", release)
    evidence = sha(json.dumps({
        "dists/stable/InRelease": file_hash(dist / "InRelease"),
        f"dists/stable/{relative}": index_hash,
        DEB: package_hash,
    }, sort_keys=True).encode())
    return repo, version, package_hash, evidence


def apt_options(work, url, token, key, cert, arch):
    work.mkdir(mode=0o700)
    source, login = work / "fixture.sources", work / "auth.conf"
    source.write_text(f"Types: deb\nURIs: {url}\nSuites: stable\nComponents: main\n"
                      f"Architectures: {arch}\nSigned-By: {key}\n")
    login.write_text(f"machine {url}/ login granary password {token}\n" if token else "")
    login.chmod(0o600)
    lists = work / "lists"
    lists.mkdir()
    settings = {
        "Dir::Etc::sourcelist": source, "Dir::Etc::sourceparts": "-",
        "Dir::Etc::netrc": login, "Dir::Etc::netrcparts": "-",
        "Dir::State::lists": lists, "Dir::Cache": work / "cache",
        "APT::Architecture": arch, "APT::Sandbox::User": "root",
        "Acquire::Languages": "none", "Acquire::Retries": "0", "Acquire::https::CaInfo": cert,
        "Acquire::AllowInsecureRepositories": "false",
        "Acquire::AllowDowngradeToInsecureRepositories": "false",
        "APT::Get::AllowUnauthenticated": "false",
    }
    return ["apt-get", *(value for name, item in settings.items() for value in ("-o", f"{name}={item}"))]


def apt_download(options, work, version, expected):
    command([*options, "download", f"{PACKAGE}={version}"], cwd=work)
    downloaded, = work.glob("*.deb")
    actual = file_hash(downloaded)
    require(actual == expected, "APT retrieved different package bytes")
    return {"deb_sha256": actual}


def publish_view(args, work, private, stack, conn, stage, sequence, name, scope, evidence):
    seed = private / "publisher"
    output = run(args.gran, "publish", private / "writer", stage, "artifact-releases",
                 "--publish-mode", "legacy-server", "--key-seed", seed, "--json",
                 "--expect-root", lab["previous_root"](args.results, sequence), *conn)
    report, = [json.loads(line) for line in output.splitlines() if line.startswith(b'{"schema_version"')]
    require(report["outcome"] == "landed" and report["completion"]["seq"] == sequence,
            "native fixture did not land")
    (args.results / f"publish-{sequence}.json").write_text(json.dumps(report, indent=2) + "\n")
    publisher = "ed25519:" + seed.with_suffix(".pub").read_bytes().hex()
    view = work / f"view-{name}"
    view.mkdir(mode=0o000)
    root = stack.enter_context(lab["mount"](args, view, sequence, publisher, private / name, conn))
    require(root == report["completion"]["id"], "verified read and publish roots differ")
    for directory, directories, files in os.walk(view, onerror=lab["raise_walk_error"]):
        require(all(stat.S_ISDIR((Path(directory) / item).lstat().st_mode) for item in directories)
                and all(stat.S_ISREG((Path(directory) / item).lstat().st_mode) for item in files),
                "native pinned snapshot contains a link or special file")
    receipt = {
        "version": 1, "required": [], "id": name, "scope": scope, "adapter": scope,
        "adapter_version": "1", "origin": "loopback", "volume": "artifact-releases",
        "sequence": sequence, "publisher": publisher, "root": root, "evidence": evidence,
        "expires_at": int(time.time()) + 3600,
    }
    if name.endswith("-b"):
        receipt.update(required=["audience"], audience="workers")
    return view, receipt


def exercise(args, work, private, bundles, cert, key, views, receipts, native):
    older, newer = bundles
    catalog, read_only = work / "catalog", work / "catalog-ro"
    catalog.mkdir()
    own(catalog, OPERATOR, 0o750)
    for name in ("receipts", "selectors"):
        path = catalog / name
        path.mkdir()
        own(path, OPERATOR, 0o2750)
    read_only.mkdir()
    run("mount", "--bind", catalog, read_only)
    try:
        run("mount", "-o", "remount,bind,ro", read_only)
        return serve(args, work, private, older, newer, cert, key, views, receipts,
                     native, catalog, read_only)
    finally:
        run("umount", read_only)


def serve(args, work, private, older, newer, cert, key, views, receipts, native, catalog, read_only):
    state = work / "edge"
    state.mkdir()
    own(state, EDGE, 0o700)
    sock, policy, trace = (state / name for name in ("auth.sock", "policy.json", "file-access.trace"))
    port, plaintext_port = lab["local_port"](), lab["local_port"]()
    root = f"https://localhost:{port}/releases"
    own(key, EDGE, 0o400)
    cert.chmod(0o444)
    caddy = work / "caddy"
    caddy.write_bytes(args.caddy.read_bytes())
    caddy.chmod(0o755)
    config = work / "Caddyfile"
    routes = "\n".join(f"import artifact_release {name} {receipt['root']} {views[name]} {sock}"
                       for name, receipt in receipts.items())
    config.write_text(f"""{{
    admin off
    auto_https disable_redirects
    servers {{
        protocols h1 h2
    }}
}}
import {newer / 'share/Caddyfile.release'}
https://localhost:{port} {{
    bind 127.0.0.1
    tls {cert} {key} {{
        protocols tls1.3
    }}
    log
    {routes}
    handle {{
        respond 404
    }}
}}
http://localhost:{plaintext_port} {{
    bind 127.0.0.1
    {routes}
}}
""")
    edge_env = {"PATH": os.environ["PATH"], "HOME": str(state), "XDG_DATA_HOME": str(state),
                "XDG_CONFIG_HOME": str(state)}
    tokens = {scope: secrets.token_hex(32) for scope in ("nix", "apt")}

    def admin(bundle, *commands, data=None):
        return run(*identity(OPERATOR), bundle / "bin/granary-artifact-admin", *commands, data=data)

    grants = {
        scope: {"digest": admin(newer, "credential-digest", data=token.encode()).decode().strip(),
                "scopes": [scope], "audiences": ["workers"]}
        for scope, token in tokens.items()
    }
    json_file(policy, list(grants.values()), EDGE, 0o600)
    inputs = work / "receipts"
    inputs.mkdir()

    def register(bundle, name):
        source = inputs / f"{name}.json"
        json_file(source, receipts[name], OPERATOR, 0o640)
        admin(bundle, "register", catalog, source)

    def select(bundle, scope, revision, release):
        output = admin(bundle, "select", catalog, scope, scope, "stable", str(revision), release)
        require(json.loads(output) == {"revision": revision + 1, "id": release}, "selector mismatch")
        persisted = admin(bundle, "status", catalog, scope, scope, "stable")
        require(json.loads(persisted) == {"revision": revision + 1, "id": release},
                "persisted selector mismatch")

    @contextmanager
    def gateway(bundle, stage):
        clear_stale_socket(sock)
        log = args.results / f"gateway-{stage}.log"
        with process([*identity(EDGE), bundle / "bin/granary-artifact-gateway",
                      read_only, policy, sock], log, edge_env) as child:
            wait_for(child, lambda: sock.is_socket() and stat.S_IMODE(sock.stat().st_mode) == 0o600, log)
            yield child

    def file_operations():
        lines = trace.read_text(errors="replace").splitlines()
        return {name: sum(f"{path}/" in line for line in lines) for name, path in views.items()}

    checks = []
    clients = private / "clients"
    clients.mkdir()
    environment = {"PATH": os.environ["PATH"], "HOME": str(private), "LC_ALL": "C"}

    def native_request(name, case, *, token, ok=True, prepared=None):
        workdir = clients / case
        url = f"{root}/{name}"
        before = file_operations()
        if name.startswith("nix-"):
            result = nix_copy(args, url, workdir, native[name]["store_path"], native["nix-key"],
                              environment, cert, token, ok=ok)
            if ok:
                require(result == native[name]["baseline"], "Nix closure differs from direct signed cache")
        else:
            options, where = prepared or (
                apt_options(workdir, url, token, native["apt-key"], cert, native["arch"]), workdir,
            )
            if prepared:
                command([*options, "download", f"{PACKAGE}={native[name]['version']}"], cwd=where, ok=ok)
                require(not list(where.glob("*.deb")), "refused APT archive was written")
                result = None
            else:
                command([*options, "update"], cwd=where, ok=ok)
                result = apt_download(options, where, native[name]["version"], native[name]["sha256"]) if ok else None
        after = file_operations()
        delta = {release: after[release] - before[release] for release in views}
        if ok:
            require(delta[name] > 0 and all(value == 0 for release, value in delta.items()
                                           if release != name), "native request touched the wrong view")
        else:
            require(not any(delta.values()), "denied native request touched a pinned view")
        checks.append({"case": case, "release": name, "outcome": "verified" if ok else "refused",
                       "view_path_operations": delta, "result": result})

    def edge_control(case, url, auth, status, body):
        before = file_operations()
        output = run("curl", "--silent", "--show-error", "--max-time", "8", "--noproxy", "*",
                     "--cacert", cert, "--write-out", "\n%{http_code}", "--config", "-", url,
                     data=f'header = "Authorization: {auth}"\n'.encode())
        served, code = output.rsplit(b"\n", 1)
        require(code.decode() == str(status), f"unexpected status for {case}")
        require(served == body, f"unexpected response body for {case}")
        after = file_operations()
        delta = {name: after[name] - before[name] for name in views}
        if status == 403:
            require(not any(delta.values()), "plaintext Basic request touched a pinned view")
        else:
            require(delta["nix-a"] > 0, "bearer control did not reach the pinned view")
        checks.append({"case": case, "client": "curl", "status": status,
                       "view_path_operations": delta})

    edge_log = args.results / "caddy.log"
    with process([*identity(EDGE), "strace", "-f", "-s", "256", "-e", "trace=%file",
                  "-o", trace, caddy, "run", "--config", config, "--adapter", "caddyfile"],
                 edge_log, edge_env) as edge:
        wait_for(edge, lambda: "serving initial configuration" in edge_log.read_text(), edge_log)
        for scope in tokens:
            register(older, f"{scope}-a")
            select(older, scope, 0, f"{scope}-a")
        with gateway(older, "pre-upgrade"):
            for scope, token in tokens.items():
                native_request(f"{scope}-a", f"{scope}-on-bearer-only-build", token=token, ok=False)

        with gateway(newer, "first") as live:
            edge_control("bearer-remains-available", f"{root}/nix-a/nix-cache-info",
                         f"Bearer {tokens['nix']}", 200, native["nix-a"]["cache_info"])
            login = base64.b64encode(f"granary:{tokens['nix']}".encode()).decode()
            edge_control("basic-requires-tls-edge",
                         f"http://localhost:{plaintext_port}/releases/nix-a/nix-cache-info",
                         f"Basic {login}", 403, b"")
            for scope, token in tokens.items():
                native_request(f"{scope}-a", f"{scope}-retained-a-after-upgrade", token=token)
                register(newer, f"{scope}-b")
                select(newer, scope, 1, f"{scope}-b")
                native_request(f"{scope}-b", f"{scope}-b-after-promotion", token=token)
            native_request("nix-b", "nix-without-credential", token=None, ok=False)
            native_request("apt-b", "apt-without-credential", token=None, ok=False)
            native_request("nix-b", "nix-using-apt-grant", token=tokens["apt"], ok=False)
            native_request("apt-b", "apt-using-nix-grant", token=tokens["nix"], ok=False)
            pending = clients / "apt-between-steps"
            options = apt_options(pending, f"{root}/apt-b", tokens["apt"],
                                  native["apt-key"], cert, native["arch"])
            command([*options, "update"], cwd=pending)
            json_file(policy, [grants["nix"]], EDGE, 0o600)
            native_request("apt-b", "apt-revoked-before-deb", token=tokens["apt"], ok=False,
                           prepared=(options, pending))
            native_request("nix-b", "nix-after-apt-revocation", token=tokens["nix"])
            json_file(policy, [grants["apt"]], EDGE, 0o600)
            native_request("nix-b", "nix-revoked-after-warm-download", token=tokens["nix"], ok=False)
            json_file(policy, list(grants.values()), EDGE, 0o600)
            live.send_signal(signal.SIGKILL)
            live.wait(timeout=5)
        with gateway(older, "downgraded"):
            for scope, token in tokens.items():
                native_request(f"{scope}-b", f"{scope}-downgrade-after-warm-download",
                               token=token, ok=False)
        with gateway(newer, "restart"):
            for scope, token in tokens.items():
                native_request(f"{scope}-b", f"{scope}-b-after-restart", token=token)
                select(newer, scope, 2, f"{scope}-a")
                native_request(f"{scope}-a", f"{scope}-a-after-rollback", token=token)
                native_request(f"{scope}-b", f"{scope}-b-pinned-after-rollback", token=token)
    (args.results / "caddy-files.trace").write_bytes(trace.read_bytes())
    return checks


def main():
    # The lab hands files to processes running under other UIDs.
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("old-bundle", "new-bundle", "gran", "granary-server", "minio", "caddy", "nix",
                 "nix-check", "nix-key", "results"):
        parser.add_argument(f"--{name}", required=True, type=lambda path: Path(path).resolve())
    for name in ("store-path-a", "store-path-b"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    require(sys.platform == "linux" and os.getuid() == 0, "run in an isolated Linux FUSE namespace")
    require(args.store_path_a != args.store_path_b, "the two Nix candidates must differ")
    require(run(args.nix, "--version").decode().strip() == QUALIFIED_NIX,
            f"the native Nix check needs the publisher's qualified client, {QUALIFIED_NIX}")
    args.results.mkdir()
    with tempfile.TemporaryDirectory(dir="/run", prefix="gna-") as tmp:
        work = Path(tmp)
        work.chmod(0o755)
        private = work / "private"
        private.mkdir(mode=0o700)
        env = {"PATH": os.environ["PATH"], "HOME": str(private), "LC_ALL": "C"}
        bundles = []
        for version, archive in (("0.2.0", args.old_bundle), ("0.3.0", args.new_bundle)):
            bundle = work / version
            bundle.mkdir()
            run("tar", "-xzf", archive, "-C", bundle)
            for tool in ("admin", "gateway"):
                name = f"granary-artifact-{tool}"
                require(run(bundle / "bin" / name, "--version").decode().strip()
                        == f"{name} {version}", "bundle version mismatch")
            bundles.append(bundle)
        keyhome = private / "gpg"
        keyhome.mkdir(mode=0o700)
        run("gpg", "--homedir", keyhome, "--batch", "--pinentry-mode", "loopback",
            "--passphrase", "", "--quick-generate-key", "Fixture <fixture@example.invalid>",
            "ed25519", "sign", "1d")
        public = private / "apt.gpg"
        public.write_bytes(run("gpg", "--homedir", keyhome, "--batch", "--export"))
        arch = run("dpkg", "--print-architecture").decode().strip()
        cert, key, pin = lab["tls_keys"](work)
        native = {"arch": arch, "apt-key": public, "nix-key": args.nix_key.read_text().strip()}
        stages, staged, nix_checks = {}, {}, {}
        for label, path in (("a", args.store_path_a), ("b", args.store_path_b)):
            cache, answer, accepted = stage_nix_release(args, private, label, path,
                                                        native["nix-key"], env)
            staged[label] = (cache, answer, path)
            nix_checks[label] = {"path_info_sha256": file_hash(answer), "accepted": accepted}
            shutil.copyfile(answer, args.results / answer.name)
        for label, refused in refused_nix_releases(args, private, staged, native["nix-key"],
                                                   env).items():
            nix_checks[label]["refused"] = refused
        nix_checks["reserved-name"] = refused_reserved_name(args, private, env)
        for (label, (cache, answer, path)), seq in zip(staged.items(), (1, 2)):
            baseline = nix_copy(args, cache.as_uri(), private / f"direct-{label}", path,
                                native["nix-key"], env)
            planned = closure_records(answer.read_bytes())
            require(baseline["closure_sha256"] == sha(json.dumps(planned, sort_keys=True).encode()),
                    "stock Nix fetched another closure than the publisher planned")
            nix_release, apt_release = f"nix-{label}", f"apt-{label}"
            native[nix_release] = {"store_path": path, "baseline": baseline,
                                   "cache_info": (cache / "nix-cache-info").read_bytes()}
            stages[nix_release] = (cache, "nix", baseline["closure_sha256"])
            repo, version, package_hash, evidence = apt_repository(private, arch, seq, keyhome)
            check = private / f"verify-apt-{label}"
            options = apt_options(check, repo.as_uri(), None, public, cert, arch)
            command([*options, "update"], cwd=check)
            apt_download(options, check, version, package_hash)
            stages[apt_release] = (repo, "apt", evidence)
            native[apt_release] = {"version": version, "sha256": package_hash}
        with lab["origin"](args, work, private, cert, key, pin) as conn, ExitStack() as lifetimes:
            views, receipts = {}, {}
            for seq, (name, (stage, scope, evidence)) in enumerate(stages.items(), 1):
                proof = run(bundles[1] / "bin/granary-artifact-admin", "credential-digest",
                            data=evidence.encode()).decode().strip()
                views[name], receipts[name] = publish_view(
                    args, work, private, lifetimes, conn, stage, seq, name, scope, f"blake3:{proof}",
                )
            results = exercise(args, work, private, bundles, cert, key, views, receipts, native)
        report = {
            "cases": results, "roots": {name: receipt["root"] for name, receipt in receipts.items()},
            "nix_checks": nix_checks,
            "nix_version": run(args.nix, "--version").decode().strip(),
            "apt_version": run("apt-get", "--version").decode().splitlines()[0],
            "linux": os.uname().release,
            "input_sha256": {item.name: file_hash(item) for item in
                             (args.gran, args.granary_server, args.minio, args.caddy,
                              args.nix_check, args.old_bundle, args.new_bundle)},
        }
        (args.results / "native-clients.json").write_text(json.dumps(report, indent=2) + "\n")
        total = sum(case.get("client") != "curl" for case in results)
        print(f"Verified {total} stock package-client cases and {len(results) - total} edge controls")


if __name__ == "__main__":
    main()
