#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Exercise two installed add-on bundles on Linux against trusted pinned views."""

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, suppress
from pathlib import Path
from urllib.request import urlopen

EDGE, OPERATOR = 22101, 22102
ADAPTER = "signed-files"
ASSET = "payload.txt"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def clear_stale_socket(sock):
    """Remove a stale gateway socket left by a stopped process, refusing anything else."""
    try:
        metadata = sock.lstat()
    except FileNotFoundError:
        return
    require(stat.S_ISSOCK(metadata.st_mode) and metadata.st_uid == EDGE,
            "unexpected socket replacement")
    sock.unlink()


def command_failure(step, error):
    """Describe a fixture subprocess failure with the program name and the stderr tail."""
    command = error.cmd
    program = command if isinstance(command, (str, bytes, os.PathLike)) else command[0]
    if isinstance(error, subprocess.TimeoutExpired):
        outcome = f"timed out after {error.timeout:g} seconds"
    else:
        outcome = f"exited with status {error.returncode}"
    detail = (error.stderr or b"")[-4096:]
    if isinstance(detail, bytes):
        detail = detail.decode(errors="replace")
    tail = "\n".join(detail.rstrip().splitlines()[-10:])
    message = f"{step}: {Path(os.fsdecode(program)).name} {outcome}"
    return RuntimeError(f"{message}\n{tail}" if tail else message)


@contextmanager
def command_step(step):
    """Give subprocess exits and timeouts the name of the failed fixture step."""
    try:
        yield
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise command_failure(step, error) from None


def run(*args, data=None, ok=True, show_failure_stdout=False, step="fixture command"):
    """Run a fixture command and optionally show its stdout on an unexpected exit."""
    with command_step(step):
        result = subprocess.run(args, input=data, capture_output=True, timeout=30)
        if (result.returncode == 0) != ok:
            error = subprocess.CalledProcessError(result.returncode, args, stderr=result.stderr)
            if show_failure_stdout:
                stdout = result.stdout.decode(errors="replace").rstrip()
                raise RuntimeError(f"{command_failure(step, error)}\n{stdout}")
            raise error
    return result.stdout


def identity(uid):
    return ["setpriv", "--reuid", str(uid), "--regid", str(EDGE), "--clear-groups",
            "--no-new-privs", "--bounding-set=-all", "--"]


def own(path, uid, mode):
    os.chown(path, uid, EDGE)
    path.chmod(mode)


@contextmanager
def process(command, log, environment=None, *, wait_group=None, cwd=None, pipe_stdout=False):
    """Run a child in its own session and reap it on exit.

    Start in cwd if given. With wait_group, kill any remaining group members
    and wait for them to exit.
    With pipe_stdout, expose the child's stdout pipe and keep stderr in log.
    """
    child = None
    interrupted = None

    def defer(signum, frame):
        """Remember the first signal delivered during child startup."""
        nonlocal interrupted
        interrupted = interrupted or signum

    try:
        try:
            with log.open("wb") as output, ExitStack() as handlers:
                # A blocked signal mask would carry over to the child at exec.
                if threading.current_thread() is threading.main_thread():
                    for signum in (signal.SIGINT, signal.SIGTERM):
                        previous = signal.getsignal(signum)
                        if previous not in (None, signal.SIG_IGN):
                            handlers.callback(signal.signal, signum, previous)
                            signal.signal(signum, defer)
                child = subprocess.Popen(command, stdout=subprocess.PIPE if pipe_stdout else output,
                                         stderr=output if pipe_stdout else subprocess.STDOUT,
                                         start_new_session=True, env=environment, cwd=cwd)
        finally:
            if interrupted is not None:
                if signal.getsignal(interrupted) == signal.SIG_DFL:
                    raise SystemExit(128 + interrupted)
                signal.raise_signal(interrupted)
        yield child
    finally:
        if child is not None:
            try:
                if child.poll() is None:
                    try:
                        os.killpg(child.pid, signal.SIGTERM)
                        with suppress(subprocess.TimeoutExpired):
                            child.wait(timeout=5)
                    finally:
                        # A further signal can end the wait early too.
                        if child.poll() is None:
                            os.killpg(child.pid, signal.SIGKILL)
                            child.wait(timeout=5)
            finally:
                if child.stdout is not None:
                    child.stdout.close()
                if wait_group is not None:
                    # The leader can exit on TERM while its descendants still hold files.
                    with suppress(ProcessLookupError):
                        os.killpg(child.pid, signal.SIGKILL)
                    wait_group(child.pid, log.stem)


def wait_for(child, condition, log):
    """Wait for fixture readiness or report its exit and recent log output."""
    timeout = 15
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and child.poll() is None:
        if condition():
            return
        time.sleep(0.025)
    detail = log.read_bytes()
    status = child.poll()
    error = (subprocess.TimeoutExpired(child.args, timeout, stderr=detail) if status is None
             else subprocess.CalledProcessError(status, child.args, stderr=detail))
    with command_step("wait for fixture readiness"):
        raise error


def json_file(path, data, uid, mode):
    scratch = path.with_suffix(".pending")
    scratch.write_text(json.dumps(data) + "\n")
    own(scratch, uid, mode)
    scratch.replace(path)


def unpack_bundles(work, archives):
    """Unpack each version's bundle under WORK and check that its programs report that version."""
    bundles = {}
    for version, archive in archives.items():
        bundle = work / version
        bundle.mkdir(mode=0o755)
        run("tar", "-xzf", archive, "-C", bundle)
        for tool in ("admin", "gateway"):
            name = f"granary-artifact-{tool}"
            require(run(bundle / "bin" / name, "--version").decode().strip()
                    == f"{name} {version}", "bundle version mismatch")
        bundles[version] = bundle
    return bundles


def create_catalog(work):
    """Create an empty catalog that only the operator can write."""
    catalog = work / "catalog"
    catalog.mkdir()
    own(catalog, OPERATOR, 0o750)
    for name in ("receipts", "selectors"):
        directory = catalog / name
        directory.mkdir()
        own(directory, OPERATOR, 0o2750)
    return catalog


@contextmanager
def read_only_bind(source, target):
    """Show SOURCE at the existing directory TARGET through a read-only bind mount."""
    run("mount", "--bind", source, target)
    try:
        run("mount", "-o", "remount,bind,ro", target)
        yield
    finally:
        run("umount", target)


def mount_id(path):
    """The kernel's ID of the one mount at PATH, or None when nothing is mounted there.

    A failed lookup and more than one mount are errors.
    """
    query = subprocess.run(
        ["findmnt", "--noheadings", "--nocanonicalize", "--output", "ID",
         "--mountpoint", path], capture_output=True, text=True, timeout=5,
    )
    if query.returncode == 1 and not query.stdout and not query.stderr:
        return None
    require(query.returncode == 0, f"mount lookup failed for {path}: {query.stderr}")
    mount, = query.stdout.split()
    return mount


@contextmanager
def gateway(bundle, catalog, policy, sock, log, environment):
    """Run BUNDLE's gateway as the serving user until the block ends. Its socket is ready on entry."""
    # Equivalent to a supervisor clearing its private runtime directory
    # after confirming the previous process has stopped.
    clear_stale_socket(sock)
    with process([*identity(EDGE), bundle / "bin/granary-artifact-gateway",
                  catalog, policy, sock], log, environment) as child:
        wait_for(child, lambda: sock.is_socket() and stat.S_IMODE(sock.stat().st_mode) == 0o600,
                 log)
        yield child


def exercise(work, out, archives, caddy, cert, key, views, receipts, payloads,
             signatures, detached):
    """A/B are independently verified, immutable mounts with the package bytes."""
    bundles = unpack_bundles(work, dict(zip(("0.1.0", "0.2.0"), archives, strict=True)))
    catalog = create_catalog(work)
    readonly = work / "readonly"
    readonly.mkdir()
    with read_only_bind(catalog, readonly):
        return _exercise(work, out, bundles, caddy, cert, key, views, receipts,
                         payloads, signatures, catalog, readonly, detached)


def _exercise(work, out, bundles, caddy, cert, key, views, receipts, payloads,
              signatures, catalog, readonly, detached):
    older, newer = bundles["0.1.0"], bundles["0.2.0"]
    state = work / "edge"
    state.mkdir()
    own(state, EDGE, 0o700)
    creds, sock = state / "policy.json", state / "gate.sock"
    trace = state / "files.trace"
    config = work / "Caddyfile"
    port = local_port()

    # Caddy and the authorization gateway share one serving identity. The
    # catalog writer runs as a different UID and the gateway only sees a RO bind.
    environment = os.environ | {"HOME": str(state), "XDG_CONFIG_HOME": str(state),
                                "XDG_DATA_HOME": str(state)}
    own(key, EDGE, 0o400)
    cert.chmod(0o444)
    aliases = {label: receipts[label]["root"] for label in ("a", "b")}
    route = "\n".join(
        f"import artifact_release {label} {aliases[label]} {views[label]} {sock}"
        for label in ("a", "b")
    )
    route += f"\nimport artifact_release wrong-root {aliases['b']} {views['a']} {sock}"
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
    {route}
    handle {{
        respond 404
    }}
}}
""")

    fixtures = work / "inputs"
    fixtures.mkdir(mode=0o755)
    cases = []

    def admin(bundle, *args, data=None, uid=OPERATOR, ok=True):
        return run(*identity(uid), bundle / "bin/granary-artifact-admin", *args,
                   data=data, ok=ok)

    def register(bundle, label, receipt, *, ok=True):
        source = fixtures / f"{label}.json"
        json_file(source, receipt, OPERATOR, 0o640)
        admin(bundle, "register", catalog, source, ok=ok)

    def select(bundle, revision, label, *, scope="fleet", adapter=ADAPTER, ok=True):
        return admin(bundle, "select", catalog, scope, adapter, "stable", str(revision),
                     label, ok=ok)

    def selected(bundle, revision, label, adapter=ADAPTER):
        raw = admin(bundle, "status", catalog, "fleet", adapter, "stable")
        require(json.loads(raw) == {"revision": revision, "id": label},
                "persisted selector mismatch")

    register(older, "a", receipts["a"])
    register(newer, "repeat-id", receipts["a"], ok=False)
    register(newer, "conflict", receipts["a"] | {"id": "conflict", "root": aliases["b"]}, ok=False)
    require(aliases["a"] != aliases["b"], "fixture releases have the same root")
    register(newer, "a-mirror", receipts["a"] | {"id": "a-mirror"})
    register(newer, "other", receipts["a"] | {"id": "other", "adapter": "other-format"})
    register(newer, "wrong-root", receipts["a"] | {"id": "wrong-root"})
    register(older, "b-unsupported", receipts["b"], ok=False)
    select(older, 0, "a")
    select(newer, 0, "a", adapter="other-format", ok=False)
    select(newer, 0, "a", scope="other", ok=False)
    select(newer, 0, "other", adapter="other-format")
    selected(newer, 1, "other", "other-format")
    admin(newer, "select", readonly, "fleet", ADAPTER, "stable", "1", "a",
          uid=EDGE, ok=False)
    cases.append({"catalog": "immutable ID, coordinate conflict, scope, adapter and writer isolation"})

    def credential(token, scopes, audiences=None):
        record = {"digest": admin(newer, "credential-digest", data=token.encode()).decode().strip(),
                  "scopes": scopes}
        if audiences is not None:
            record["audiences"] = audiences
        return record

    workers, general, split = (secrets.token_hex(32) for _ in range(3))
    grants = [credential(workers, ["fleet"], ["workers"]), credential(general, ["fleet"]),
              credential(split, ["fleet"]), credential(split, ["other"], ["workers"])]
    json_file(creds, grants, EDGE, 0o600)

    def opened(label):
        prefix = str(views[label]) + "/"
        if not trace.exists():
            return 0
        return sum(prefix in line for line in trace.read_text(errors="replace").splitlines())

    def request(label, version, status, *, token=workers, path=ASSET, payload=None,
                headers=(), head=False, method=None, http="2", no_open=False):
        before = {key: opened(key) for key in views}
        response_headers = state / "response-headers"
        command = ["curl", "--silent", "--show-error", "--max-time", "8",
                   "--dump-header", response_headers,
                   "--cacert", cert, "--path-as-is", f"--http{http}",
                   "--write-out", "\\n%{http_code} %{http_version}", "--config", "-"]
        if head:
            command.append("--head")
        if method is not None:
            command.extend(["--request", method])
        command.extend(["--", f"https://localhost:{port}/releases/{label}/{path}"])
        options = "".join(f'header = "{header}"\n' for header in headers)
        if token:
            options += f'header = "Authorization: Bearer {token}"\n'
        output = run(*command, data=options.encode())
        body, code = output.rsplit(b"\n", 1)
        code, protocol = code.split()
        require(int(code) == status, f"{version}/{label}/{path} expected {status}, got {code!r}")
        require(protocol.decode() == ("2" if http == "2" else "1.1"), "HTTP negotiation mismatch")
        response = response_headers.read_bytes().lower()
        if status in (200, 206):
            require(b"cache-control: private, no-store" in response, "shared caching allowed")
        if status == 403:
            require(b"etag:" not in response and b"content-range:" not in response,
                    "denial disclosed file metadata")
        if head:
            require(body.startswith(b"HTTP/"), "expected HEAD headers")
        else:
            require(body == (payload if payload is not None else b""), "unexpected file bytes")
        after = {key: opened(key) for key in views}
        if no_open:
            require(after == before, "refused request touched the pinned views")
        if payload and label in views:
            require(after[label] > before[label], "trace missed a successful origin file access")
        cases.append({"case": version, "release": label, "path": path, "http": protocol.decode(),
                      "status": status, "view_operations": {key: after[key] - before[key] for key in views},
                      "response_sha256": sha(body) if payload else None})
        return body

    def serving(bundle, stage):
        return gateway(bundle, readonly, creds, sock, out / f"gateway-{stage}.log", environment)

    caddy_log = out / "caddy.log"
    with process([*identity(EDGE), "strace", "-f", "-s", "256", "-e",
                  "trace=%file", "-o", trace, caddy, "run", "--config", config, "--adapter",
                  "caddyfile"], caddy_log, environment) as edge:
        wait_for(edge, lambda: "serving initial configuration" in caddy_log.read_text(), caddy_log)
        with serving(older, "original") as old:
            request("a", "old reader", 200, payload=payloads["a"], http="1.1")
            # Hard-stop with a stale socket pathname still present.
            old.kill()
            old.wait(timeout=5)
            require(sock.is_socket(), "expected a stale socket after SIGKILL")
            request("a", "authorization unavailable during restart", 502, no_open=True)

        with serving(newer, "upgraded"):
            selected(newer, 1, "a")
            request("a", "new reader accepts retained old receipt", 200, payload=payloads["a"])
            request("b", "unregistered receipt", 403, no_open=True)
            register(newer, "b", receipts["b"])
            promote = [
                *identity(OPERATOR), newer / "bin/granary-artifact-admin", "select",
                catalog, "fleet", ADAPTER, "stable", "1", "b",
            ]
            with ThreadPoolExecutor(max_workers=2) as executor:
                statuses = list(executor.map(
                    lambda _: subprocess.run(promote, capture_output=True, timeout=10).returncode,
                    range(2),
                ))
            require(sorted(statuses) == [0, 1], "expected one winner of competing promotions")
            selected(newer, 2, "b")

        with serving(older, "pre-first-read"):
            request("b", "old reader before first HTTP file read", 403, no_open=True)

        with serving(newer, "warm-up"):
            request("b", "audience and scope grant", 200, payload=payloads["b"])
            request("b", "detached signature served intact", 200, path="payload.sig",
                    payload=signatures["b"])
            request("b", "authorized range", 206, headers=("Range: bytes=0-7",),
                    payload=payloads["b"][:8])
            request("b", "authorized HEAD", 200, head=True)
            request("b", "warm path wrong audience", 403, token=general, no_open=True)
            request("b", "scope and audience on different grants", 403, token=split, no_open=True)
            request("b", "duplicate credentials", 403, headers=(f"Authorization: Bearer {general}",),
                    no_open=True)
            json_file(creds, grants[1:], EDGE, 0o600)
            request("b", "range after revocation", 403,
                    headers=("Range: bytes=0-7",), no_open=True)
            request("b", "warm path after revocation", 403,
                    headers=("If-None-Match: *",), no_open=True)
            json_file(creds, grants, EDGE, 0o600)
            request("wrong-root", "Caddy route configured with wrong pin", 403, no_open=True)
            request("b", "encoded path separator", 400, path="nested%2fpayload.txt", no_open=True)
            request("b", "restricted method with forged forwarded GET", 405, method="POST",
                    headers=("X-Forwarded-Method: GET",), no_open=True)
            request("b", "directory index unavailable", 404, path="nested")
            request("a", "pinned A survives B promotion", 200, payload=payloads["a"])

        with serving(older, "downgraded"):
            selected(older, 2, "b")
            request("b", "old reader after B warmed", 403, no_open=True)
            request("b", "old reader refuses HEAD for new rule", 403, head=True, no_open=True)
            request("b", "old reader refuses conditional range for new rule", 403,
                    headers=("If-None-Match: *", "Range: bytes=0-7"), no_open=True)
            select(older, 1, "a", ok=False)
            select(older, 2, "a")
            selected(older, 3, "a")
            request("a", "old reader and selector rolled back", 200, payload=payloads["a"])
            request("b", "rollback preserves unsupported pinned B", 403, no_open=True)

        with serving(newer, "after-rollback"):
            selected(newer, 3, "a")
            request("a", "new reader after rollback restart", 200, payload=payloads["a"])
            request("b", "retained B still serves its own bytes", 200, payload=payloads["b"])
            detached()
            request("b", "detached mount cannot expose underlying file", 404,
                    path="underlay.txt")
    (out / "caddy-files.trace").write_bytes(trace.read_bytes())
    return {
        "bundles": {version: str(bundle.name) for version, bundle in bundles.items()},
        "roots": aliases,
        "payload_sha256": {label: sha(payload) for label, payload in payloads.items()},
        "cases": cases,
    }


def file_hash(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def local_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def tls_keys(work):
    """Generate a loopback TLS certificate and return its files and SPKI pin."""
    cert, key = work / "cert.pem", work / "key.pem"
    run("openssl", "req", "-x509", "-sha384", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1",
        "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext",
        "subjectAltName=DNS:localhost,IP:127.0.0.1", "-out", cert, "-keyout", key,
        step="create fixture TLS certificate")
    public = run("openssl", "x509", "-in", cert, "-pubkey", "-noout", step="read fixture TLS public key")
    spki = run("openssl", "pkey", "-pubin", "-outform", "der", data=public, step="encode fixture TLS public key")
    return cert, key, "sha256/" + base64.b64encode(hashlib.sha256(spki).digest()).decode()


def listening(child, log, expression):
    def line():
        return re.search(expression, log.read_text())

    wait_for(child, line, log)
    result = line()
    require(result is not None, "listener address missing")
    return result[1]


def s3_environment(endpoint, bucket, username, secret):
    """Return a GranaryFS fixture server's S3 settings."""
    return {
        "AWS_ACCESS_KEY_ID": username, "AWS_SECRET_ACCESS_KEY": secret,
        "GRANARY_STORE": "s3:", "GRANARY_STORE_BUCKET": bucket, "GRANARY_STORE_ENDPOINT": endpoint,
        "GRANARY_STORE_REGION": "us-east-1",
    }


@contextmanager
def object_store(args, work, private, settings=None):
    """Run MinIO with an empty bucket, and yield the environment that lets a server use it.

    SETTINGS are more environment variables for MinIO.
    """
    s3 = f"http://127.0.0.1:{local_port()}"
    bucket = "artifact-pilot"
    username, secret = "artifact-lab", secrets.token_hex(32)
    environment = {"PATH": os.environ["PATH"], "HOME": str(private), "LC_ALL": "C"}
    storage = environment | {"MINIO_ROOT_USER": username, "MINIO_ROOT_PASSWORD": secret,
                             **(settings or {})}
    log = args.results / "minio.log"

    def ready():
        try:
            with urlopen(s3 + "/minio/health/cluster", timeout=0.5) as response:
                return response.status == 200
        except OSError:
            return False

    with process([args.minio, "server", "--address", s3.removeprefix("http://"),
                  "--console-address", "127.0.0.1:0", work / "objects"], log, storage) as child:
        wait_for(child, ready, log)
        store = environment | s3_environment(s3, bucket, username, secret)
        bucket_request(store, "", "--request", "PUT")
        yield store


def bucket_request(store, path, *options):
    """Send a signed request for PATH in the bucket of STORE, and return the response body."""
    login = f'user = "{store["AWS_ACCESS_KEY_ID"]}:{store["AWS_SECRET_ACCESS_KEY"]}"\n'
    return run("curl", "--fail", "--silent", "--show-error", "--max-time", "15", "--config", "-",
               "--aws-sigv4", "aws:amz:us-east-1:s3", *options,
               f"{store['GRANARY_STORE_ENDPOINT']}/{store['GRANARY_STORE_BUCKET']}/{path}",
               data=login.encode())


@contextmanager
def granary_server(program, log, environment, cert, key):
    """Run a granary-server on a free loopback port. Yields its process and address once it listens."""
    settings = {"GRANARY_LISTEN": "127.0.0.1:0", "GRANARY_TLS_CERT": str(cert),
                "GRANARY_TLS_KEY": str(key), "RUST_LOG": "info"}
    with process([program], log, environment | settings) as server:
        yield server, listening(server, log, r'"addr":"(127\.0\.0\.1:[1-9][0-9]*)"')


@contextmanager
def writable_server_process(program, log, store, cert, key):
    """Yield the loopback process and address with fixture writes enabled."""
    # This loopback origin has no authority, so the labs' legacy-server publishes
    # need the opt-in; without it the server answers storage writes with 405.
    config = store | {"GRANARY_ALLOW_UNAUTHENTICATED_WRITES": "true"}
    with granary_server(program, log, config, cert, key) as server:
        yield server


@contextmanager
def writable_server(program, log, store, cert, key, pin):
    """Run a server that `publish` can write to. Yields the connection arguments of gran."""
    with writable_server_process(program, log, store, cert, key) as (_, address):
        yield ["--endpoint", f"https://{address}", "--pin", pin]


@contextmanager
def origin(args, work, private, cert, key, pin):
    with (object_store(args, work, private) as store,
          writable_server(args.granary_server, args.results / "granary.log", store,
                          cert, key, pin) as connection):
        yield connection


@contextmanager
def mount(args, view, sequence, key, cache, connection):
    log = args.results / f"mount-{sequence}.log"
    # --force is only for this disposable underlay-sentinel test.
    with process([args.gran, "mount", "artifact-releases", view, "--foreground",
                  "--seq", str(sequence), "--root-key", key, "--cache-dir", cache,
                  "--allow-other", "--force", *connection], log) as child:
        wait_for(child, lambda: os.path.ismount(view), log)
        try:
            yield listening(child, log, rf"seq={sequence} root=(blake3:[0-9a-f]{{64}})")
        finally:
            run(args.gran, "umount", view)


def previous_root(results, sequence):
    """The root id of the version before `sequence`, as `--expect-root` takes it."""
    if sequence == 1:
        return "none"
    report = json.loads((results / f"publish-{sequence - 1}.json").read_text())
    return report["completion"]["id"]


def publish_command(args, private, stage, sequence, connection, *, mode="legacy-server"):
    """The command that publishes STAGE as version SEQUENCE, after the version before it."""
    return [args.gran, "publish", private / "writer", stage, "artifact-releases",
            "--publish-mode", mode, "--key-seed", private / "publisher", "--json",
            "--expect-root", previous_root(args.results, sequence), *connection]


def landed_report(stdout, sequence):
    """The JSON report in the output of a publication, which must have landed as SEQUENCE."""
    report, = [json.loads(line) for line in stdout.splitlines() if line.startswith(b'{"schema_version"')]
    require(report["outcome"] == "landed" and report["completion"]["seq"] == sequence,
            "fixture publication did not land")
    return report


def publish(args, private, stage, sequence, connection, *, mode="legacy-server",
            show_failure_stdout=False):
    """Publish STAGE as version SEQUENCE and return its root id.

    Writes the report to publish-SEQUENCE.json in the results directory. A caller can
    opt into showing the JSON refusal on stdout when publish exits unsuccessfully.
    """
    stdout = run(*publish_command(args, private, stage, sequence, connection, mode=mode),
                 show_failure_stdout=show_failure_stdout, step="publish fixture")
    report = landed_report(stdout, sequence)
    (args.results / f"publish-{sequence}.json").write_text(json.dumps(report, indent=2) + "\n")
    return report["completion"]["id"]


def publisher_key(private):
    """The public key of the publisher that `publish` uses, as `--root-key` takes it."""
    return "ed25519:" + (private / "publisher.pub").read_bytes().hex()


def require_plain_tree(view):
    """Require that VIEW holds only directories and regular files."""
    def raise_walk_error(error):
        raise error

    for directory, directories, files in os.walk(view, onerror=raise_walk_error):
        require(all(stat.S_ISDIR((Path(directory) / name).lstat().st_mode) for name in directories)
                and all(stat.S_ISREG((Path(directory) / name).lstat().st_mode) for name in files),
                "pinned view has a link or special file")


def release_receipt(name, scope, adapter, sequence, publisher, root):
    """A receipt for one published version, valid for an hour. The caller adds the evidence."""
    return {
        "version": 1, "required": [], "id": name, "scope": scope, "adapter": adapter,
        "adapter_version": "1", "origin": "loopback", "volume": "artifact-releases",
        "sequence": sequence, "publisher": publisher, "root": root,
        "expires_at": int(time.time()) + 3600,
    }


def workers_only():
    """The receipt fields that let only the workers audience read a release."""
    return {"required": ["audience"], "audience": "workers"}


def asset_keys(private):
    """Create the Ed25519 key pair that signs the release payloads."""
    key, verifier = private / "asset-key.pem", private / "asset.pub"
    run("openssl", "genpkey", "-algorithm", "Ed25519", "-out", key, step="generate fixture signing key")
    run("openssl", "pkey", "-in", key, "-pubout", "-out", verifier, step="read fixture signing public key")
    return key, verifier


def install_caddy(args, work):
    """Copy the Caddy program to where the serving user can run it."""
    caddy = work / "caddy"
    caddy.write_bytes(args.caddy.read_bytes())
    caddy.chmod(0o755)
    return caddy


def prepare_release(args, private, work, label, sequence, connection, lifetime, asset_key,
                    verifier, digest_tool):
    stage = private / f"stage-{label}"
    stage.mkdir()
    payload = (f"signed release {label}\n" * 512).encode()
    asset = stage / ASSET
    asset.write_bytes(payload)
    signature = stage / "payload.sig"
    run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", asset_key, "-in", asset, "-out", signature)
    (stage / "nested").mkdir()
    (stage / "nested" / "index.html").write_text("directory sentinel")
    published = publish(args, private, stage, sequence, connection)
    publisher = publisher_key(private)
    view = work / f"view-{label}"
    view.mkdir()
    (view / "underlay.txt").write_text("mount underlay secret")
    view.chmod(0o000)
    root = lifetime.enter_context(mount(args, view, sequence, publisher,
                                        private / f"cache-{label}", connection))
    require(root == published, "publication and verified mount roots differ")
    require_plain_tree(view)
    run("openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", verifier,
        "-sigfile", view / signature.name, "-in", view / ASSET)
    require((view / ASSET).read_bytes() == payload, "pinned view has wrong output bytes")
    receipt = release_receipt(label, "fleet", ADAPTER, sequence, publisher, root)
    # Hash the hexadecimal SHA-256 of the verification record and the signed bytes.
    sig_bytes = signature.read_bytes()
    evidence = sha(json.dumps(receipt, sort_keys=True).encode() + payload + sig_bytes)
    receipt["evidence"] = "blake3:" + run(digest_tool, "credential-digest",
                                          data=evidence.encode()).decode().strip()
    if label == "b":
        receipt.update(workers_only())
    return view, receipt, payload, sig_bytes


def main():
    # The lab hands files to processes running under other UIDs.
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("old-bundle", "new-bundle", "gran", "granary-server", "minio", "caddy", "results"):
        parser.add_argument(f"--{option}", type=lambda path: Path(path).resolve(), required=True)
    args = parser.parse_args()
    require(sys.platform == "linux" and os.getuid() == 0,
            "run in a disposable Linux mount namespace with FUSE and mount privileges")
    args.results.mkdir()
    archives = args.old_bundle, args.new_bundle
    with tempfile.TemporaryDirectory(dir="/run", prefix="ga-") as temp:
        work = Path(temp)
        work.chmod(0o755)
        private = work / "private"
        private.mkdir(0o700)
        app_key, verifier = asset_keys(private)
        run("tar", "-xzf", args.old_bundle, "-C", private, "bin/granary-artifact-admin")
        digest_tool = private / "bin/granary-artifact-admin"
        caddy = install_caddy(args, work)
        cert, key, pin = tls_keys(work)
        with origin(args, work, private, cert, key, pin) as connection:
            with ExitStack() as mount_a, ExitStack() as mount_b:
                views, receipts, payloads, signatures = {}, {}, {}, {}
                for label, sequence, owner in (("a", 1, mount_a), ("b", 2, mount_b)):
                    views[label], receipts[label], payloads[label], signatures[label] = (
                        prepare_release(args, private, work, label, sequence, connection,
                                        owner, app_key, verifier, digest_tool)
                    )
                result = exercise(work, args.results, archives, caddy, cert, key, views, receipts,
                                  payloads, signatures, detached=mount_b.close)
    result["inputs_sha256"] = {
        path.name: file_hash(path)
        for path in (*archives, args.gran, args.granary_server, args.minio, args.caddy)
    }
    result["linux"] = os.uname().release
    (args.results / "compatibility.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"Verified {len(result['cases'])} packaged compatibility cases")


if __name__ == "__main__":
    main()
