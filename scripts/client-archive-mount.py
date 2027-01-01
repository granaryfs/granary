#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Prove that a static client archive mounts on this Linux kernel as an ordinary user."""

import argparse
from contextlib import contextmanager, suppress
import gzip
import os
from pathlib import Path
import re
from runpy import run_path
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib

SCRIPTS = Path(__file__).resolve().parent
ARCHIVE = run_path(str(SCRIPTS.parent / "packaging/check-client-archive.py"))
# The demo's own timeout would move gran into a process group that bounded() does
# not end. Here it drops its two options and only runs the command.
DEMO = ["bash", "-eu", "-c", '. "$1"; shift; timeout() { shift 2; "$@"; }; "$@"',
        "granary-demo", SCRIPTS / "granary-demo.sh"]
STEP_SECONDS = 25
interrupted = None


def unpack_client(archive, work, machine):
    """Verify and unpack the same archive bytes, then return the native gran path."""
    top = archive.name.removesuffix(".tar.gz")
    if not re.fullmatch(rf"granary-client-[a-zA-Z0-9._-]+-linux-{machine}\.tar\.gz", archive.name):
        raise ValueError(f"{archive.name} does not name a Linux {machine} client archive")
    packed = archive.read_bytes()
    if not ARCHIVE["archive_checksum_matches"](archive, packed):
        raise ValueError(f"{archive.name}.sha256 does not match the archive")
    entries, contents = ARCHIVE["read_archive"](gzip.decompress(packed), top)
    wanted = ARCHIVE["expected_entries"](ARCHIVE["FILES"], 0, top)
    # Check the path, type and mode of every entry before writing any of them.
    if [entry[:3] for entry in entries] != [entry[:3] for entry in wanted]:
        raise ValueError(f"{archive.name} has unexpected archive entries")
    problems = ARCHIVE["program_problems"](contents["gran"], machine)
    if problems:
        raise ValueError("\n".join(problems))
    destination = work / top
    destination.mkdir()
    for name, (mode, _) in ARCHIVE["FILES"].items():
        path = destination / name
        path.write_bytes(contents[name])
        path.chmod(mode)
    return destination / "gran"


def bounded(command, *, check=False, **options):
    """Run one short command; at the limit, end it with every process in its group."""
    with subprocess.Popen(command, start_new_session=True, **options) as child:
        try:
            stdout, stderr = child.communicate(timeout=STEP_SECONDS)
        except BaseException:
            # A reaped child, for example with output that is no text, has no group ID
            # of its own. macOS answers EPERM when every process in the group has ended.
            if child.returncode is None:
                with suppress(PermissionError):
                    os.killpg(child.pid, signal.SIGKILL)
            raise
    if check and child.returncode:
        raise subprocess.CalledProcessError(child.returncode, command, stdout, stderr)
    return subprocess.CompletedProcess(command, child.returncode, stdout, stderr)


def check_interrupted():
    """Stop at a point where all resources have registered cleanup."""
    if interrupted is not None:
        raise ValueError(f"stopped by signal {signal.Signals(interrupted).name}")


@contextmanager
def workspace(parent):
    """Remove the private files after confirming that the kernel lists no mount there."""
    def remember_signal(number, _frame):
        """Defer interruption until the next check outside resource acquisition."""
        global interrupted
        if interrupted is None:
            interrupted = number

    global interrupted
    interrupted = None
    handlers = {sig: signal.signal(sig, remember_signal)
                for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)}
    try:
        work = Path(tempfile.mkdtemp(prefix="granary-archive-mount-", dir=parent))
        try:
            check_interrupted()
            yield work
        finally:
            if "view" in os.listdir(work):
                # The same locale as in mount_row, so that both accept the same paths.
                bounded([SCRIPTS / "ci-mounts.sh", "check", "--under", work], stdout=subprocess.DEVNULL,
                        check=True, env={**os.environ, "LC_ALL": "C"})
            shutil.rmtree(work)
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)


def run(command, *, env, check=True):
    """Run a bounded proof step and surface its diagnostics on failure."""
    check_interrupted()
    result = bounded(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if check and result.returncode:
        raise ValueError(f"{Path(command[0]).name} failed ({result.returncode})\n"
                         f"{result.stdout}{result.stderr}".rstrip())
    check_interrupted()
    return result


@contextmanager
def running(command, log, env):
    """Own and reap one fixture process, including on failure or interruption."""
    check_interrupted()
    with log.open("wb") as output:
        child = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT, env=env,
                                 start_new_session=True)
    try:
        yield child
    except Exception as error:
        # Report it after the cleanup, because a full output pipe can block.
        error.add_note(log.read_text(errors="replace"))
        raise
    finally:
        # A child that has ended was reaped, so its group ID can belong to others.
        if child.poll() is None:
            # The private process group includes any helper the child launched.
            with suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGTERM)
                with suppress(subprocess.TimeoutExpired):
                    child.wait(timeout=15)
                # A helper can outlive the child, so end the whole group. macOS, where
                # only the tests run, answers EPERM for a group that is just ending.
                with suppress(PermissionError):
                    os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=5)


def wait_ready(child, probe):
    """Wait for positive readiness evidence while the child is alive."""
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        check_interrupted()
        if child.poll() is not None:
            raise ValueError(f"{Path(child.args[0]).name} exited before readiness ({child.returncode})")
        observed = probe()
        if observed:
            return observed
        time.sleep(0.1)
    raise ValueError(f"{Path(child.args[0]).name} did not become ready")


def mount_row(mount, env):
    """Return the only GranaryFS mount row in the private workspace, if present."""
    paths = bounded([SCRIPTS / "ci-mounts.sh", "list", "--under", mount.parent],
                    check=True, stdout=subprocess.PIPE, env=env).stdout
    if not paths:
        return None
    if paths != os.fsencode(mount) + b"\0":
        raise ValueError(f"unexpected or stacked mounts under {mount.parent}")
    row = bounded(["findmnt", "-Crn", "-o", "ID,SOURCE,FSTYPE,OPTIONS", "--mountpoint", mount],
                  check=True, stdout=subprocess.PIPE, text=True, env=env).stdout.split()
    if len(row) != 4 or not row[0].isdigit() or row[1:3] != ["gran", "fuse.gran"]:
        raise ValueError(f"unexpected mount at {mount}")
    if not {"ro", f"user_id={os.geteuid()}"} <= set(row[3].split(",")):
        raise ValueError(f"mount at {mount} is not read-only and owned by this user")
    return row[0], row[3]


@contextmanager
def mounted(command, mount, log, env):
    """Wait for the mount and detach only its row if a proof step fails."""
    if mount_row(mount, env) is not None:
        raise ValueError(f"a mount already exists at {mount}")
    child = identity = None
    try:
        with running(command, log, env) as child:
            identity = wait_ready(child, lambda: mount_row(mount, env))
            yield child, identity
            if child.wait(timeout=20):
                raise ValueError(f"mount daemon exited with status {child.returncode}")
    finally:
        if child is not None and (row := mount_row(mount, env)) is not None:
            if identity is not None and row != identity:
                raise ValueError(f"mount identity changed at {mount}")
            bounded([env["FUSERMOUNT_PATH"], "-uz", "--", mount], check=True, env=env)
            if mount_row(mount, env) is not None:
                raise ValueError(f"mount survived teardown at {mount}")
            if sys.exc_info()[0] is None:
                raise ValueError(f"mount needed teardown at {mount}")


def prove_mount(gran, server, work, mount, env):
    """Compare cold and cached reads and prove the three unmount outcomes."""
    source = work / "source"
    (source / "nested").mkdir(parents=True)
    (source / "hello").write_bytes(b"Hello from Granary\n")
    # Three MiB exceeds granary_core::thresh::MAX_GRAIN (two MiB).
    (source / "nested/blob").write_bytes((b"A" + b"B" * 1023) * 2048 + b"C" * (1024 * 1024))

    pin = run([*DEMO, "create_demo_certificate", work], env=env).stdout.strip()
    server_log = work / "server.log"
    compare = ["diff", "-qr", "--no-dereference", "--", source, mount]
    def unmount(identity, *, options="-u", check=True):
        """Ask fusermount3 to unmount the verified fixture mount."""
        if mount_row(mount, env) != identity:
            raise ValueError(f"mount identity changed at {mount}")
        return run([env["FUSERMOUNT_PATH"], options, "--", mount], env=env, check=check)

    with running([*DEMO, "serve_demo", work, server, "127.0.0.1:0"], server_log, env) as origin:
        address = wait_ready(origin, lambda: re.search(
            r'"addr":"(127\.0\.0\.1:[1-9][0-9]*)"', server_log.read_text()))
        endpoint = "https://" + address[1]
        key = run([*DEMO, "publish_demo_tree", work, gran, endpoint, pin], env=env).stdout.strip()
        print("Published the signed sample tree.", flush=True)
        command = [gran, "mount", "example", mount, "--endpoint", endpoint, "--pin", pin,
                   "--root-key", key, "--cache-dir", work / "cache", "--foreground"]
        with mounted(command, mount, work / "cold.log", env) as (_, identity):
            print("Mounted the archive client through FUSE as the invoking user.", flush=True)
            run(compare, env=env)
            print("Cold reads matched the full sample tree.", flush=True)
            unmount(identity)
            if mount_row(mount, env) is not None:
                raise ValueError("ordinary unmount left the idle mount attached")
        print("Ordinary unmount removed the idle mount.", flush=True)

        # The new mount has neither kernel file pages nor the first daemon's
        # RAM cache. Startup resolves the manifest while the server is up.
        with mounted(command, mount, work / "cached.log", env) as (_, identity):
            origin.terminate()
            if origin.wait(timeout=15):
                raise ValueError(f"server exited with status {origin.returncode}")
            run(compare, env=env)
            print("Cached reads matched the full tree on a fresh mount with the server stopped.", flush=True)
            held = ["bash", "-ec", 'exec 3<"$1"; echo ready; exec sleep 120', "hold", mount / "hello"]
            log = work / "held.log"
            with running(held, log, env) as holder:
                wait_ready(holder, lambda: log.read_text() == "ready\n")
                busy = unmount(identity, check=False)
                if busy.returncode != 1 or "Device or resource busy" not in busy.stderr:
                    raise ValueError(f"ordinary unmount did not report a busy mount ({busy.returncode})\n{busy.stderr}")
                if mount_row(mount, env) != identity or holder.poll() is not None:
                    raise ValueError("ordinary unmount disturbed the busy mount or its open file")
                run(compare, env=env)
                print("Ordinary unmount refused the busy mount and reads still matched.", flush=True)
                unmount(identity, options="-uz")
                if mount_row(mount, env) is not None or holder.poll() is not None:
                    raise ValueError("lazy detach did not remove the mount while the file was held")
            print("Lazy detach removed the busy mount.", flush=True)


def main():
    """Run the archive mount proof with two explicit build inputs."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="client .tar.gz with its .sha256 beside it")
    parser.add_argument("server", type=Path, help="built granary-server executable")
    args = parser.parse_args()
    # gran refuses a signing key below a folder that a group can write to.
    os.umask(0o077)
    system = os.uname()
    try:
        if system.sysname != "Linux" or system.machine not in {"aarch64", "x86_64"} or os.geteuid() == 0:
            raise ValueError("run this check as an ordinary user on x86_64 or arm64 Linux")
        server = args.server.resolve(strict=True)
        if not server.is_file() or not os.access(server, os.X_OK):
            raise ValueError(f"{args.server} is not an executable server program")
        helper = shutil.which("fusermount3")
        if helper is None:
            raise ValueError("fusermount3 is required. On Ubuntu, run sudo apt-get install fuse3")
        uid, gid = os.geteuid(), os.getegid()
        runtime = Path(f"/run/user/{uid}")
        if not runtime.is_dir():
            raise ValueError(f"{runtime} is missing. To provision it, run "
                             f"sudo install -d -m 0700 -o {uid} -g {gid} {runtime}")
        pages = os.sysconf("SC_PAGE_SIZE")
        print(f"{system.machine} Linux {system.release}, page size {pages} bytes.", flush=True)

        # gran leaves a lock file for the mountpoint in the runtime directory. If
        # it has to be killed, its socket and mount record may stay there too.
        with workspace(Path(tempfile.gettempdir()).resolve()) as work:
            mount = work / "view"
            env = {"PATH": os.environ["PATH"], "HOME": str(work / "home"),
                   "TMPDIR": str(work), "LC_ALL": "C", "FUSERMOUNT_PATH": os.path.abspath(helper)}
            (work / "home").mkdir()
            gran = unpack_client(args.archive, work, system.machine)
            run([gran, "--version"], env=env)
            print("Verified the archive checksum and ran its native static gran.", flush=True)
            if mount_row(mount, env) is not None:
                raise ValueError(f"a mount already exists at {mount}")
            mount.mkdir()
            prove_mount(gran, server, work, mount, env)
        check_interrupted()
    except (ValueError, OSError, EOFError, KeyError, tarfile.TarError, zlib.error,
            subprocess.SubprocessError) as error:
        print(f"Client archive mount failed: {error}", *getattr(error, "__notes__", ()), sep="\n", file=sys.stderr)
        return 128 + interrupted if interrupted is not None else 1
    print("Removed the mounts, fixture processes and work directory.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
