#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
"""Show what this Linux kernel does when a read-only FUSE filesystem changes its version.

A few hundred bytes of files are served straight from /dev/fuse, without GranaryFS, and
then replaced by a second version. Each line of the output is one observation. Nothing is
judged: docs/moving-mounts-plan.md says what the plan takes from it. Run as root on Linux:

sudo python3 -I scripts/probes/fuse-version-switch.py
"""

import ctypes
import json
import mmap
import os
import platform
import selectors
import socket
import stat
import struct
import sys
import tempfile
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

# include/uapi/linux/fuse.h
LOOKUP, FORGET, GETATTR, READLINK, OPEN, READ, STATFS, RELEASE = 1, 2, 3, 5, 14, 15, 17, 18
FLUSH, INIT, OPENDIR, READDIR, RELEASEDIR, INTERRUPT, DESTROY, BATCH_FORGET = (
    25, 26, 27, 28, 29, 36, 38, 42)
NAMES = {LOOKUP: "lookup", GETATTR: "getattr", READLINK: "readlink", OPEN: "open", READ: "read", RELEASE: "release",
         OPENDIR: "opendir", READDIR: "readdir", RELEASEDIR: "releasedir"}
# The last one makes the kernel look up every name again. Linux 6.18 has it, older ones may not.
NOTIFY_INVAL_INODE, NOTIFY_INVAL_ENTRY, NOTIFY_INC_EPOCH = 2, 3, 8
FOPEN_KEEP_CACHE, FOPEN_CACHE_DIR = 2, 8
ROOT, ENOENT, ENOSYS = 1, 2, 38
MS_RDONLY_NOSUID_NODEV, MNT_DETACH = 7, 2
PAGE = mmap.PAGESIZE

# A node is (number, children) for a folder, (number, bytes) for a file, and (number, text) for
# a symbolic link. The folder `kept` keeps its number in both versions. Pages differ, so that
# each shows where it came from.
def pages(version):
    return b"".join(f"{version} page {page}".encode().ljust(PAGE, b".") for page in range(4))


SAME = (20, pages("same"))
IN_PLACE = [
    {"same": SAME, "changed": (21, pages("old")), "gone": (22, pages("old")),
     "replaced": (30, {"inner": (31, pages("old"))}), "kept": (35, {"inner": (36, pages("old"))})},
    {"same": SAME, "changed": (41, pages("new")), "added": (42, pages("new")),
     "replaced": (50, {"inner": (51, pages("new"))}), "kept": (35, {"inner": (56, pages("new"))})}]
OLD, NEW = ((number, {"file": (number + 1, pages(version)),
                      "folder": (number + 2, {"inner": (number + 3, pages(version))})})
            for number, version in ((60, "old"), (70, "new")))
LATEST_FOLDER = [{"latest": OLD}, {"latest": NEW}]
LATEST_LINK = [{"latest": (80, "@seq/1"), "@seq": (81, {"1": OLD})},
               {"latest": (82, "@seq/2"), "@seq": (81, {"1": OLD, "2": NEW})}]


class Filesystem:
    """Answer the requests of one mount, and change its version when the control socket says so."""

    def __init__(self, device, control, versions, lifetime, folder_flags):
        self.device, self.control, self.versions = device, control, versions
        self.lifetime, self.folder_flags = lifetime, folder_flags
        self.version, self.seen = 0, Counter()
        # The kernel can ask for a node of the old version until it has forgotten it.
        self.nodes = [{ROOT: tree} for tree in versions]
        for nodes, tree in zip(self.nodes, versions):
            self.add(nodes, tree)

    def add(self, nodes, tree):
        for number, content in tree.values():
            nodes[number] = content
            if isinstance(content, dict):
                self.add(nodes, content)

    def node(self, number):
        """The content of a node, and its version: the newest one if that has the node."""
        version = self.version if number in self.nodes[self.version] else 1 - self.version
        return self.nodes[version][number], version

    def attributes(self, number):
        content, version = self.node(number)
        mode = {dict: stat.S_IFDIR | 0o555, str: stat.S_IFLNK | 0o777}.get(
            type(content), stat.S_IFREG | 0o444)
        seconds = 1_000_000 * (version + 1)
        return struct.pack("<6Q10I", number, PAGE if isinstance(content, dict) else len(content), 0,
                           seconds, seconds, seconds, 0, 0, 0, mode, 1, 0, 0, 0, PAGE, 0)

    def reply(self, unique, body=b"", error=0):
        os.write(self.device, struct.pack("<IiQ", 16 + len(body), -error, unique) + body)

    def answer(self, request):
        _, operation, unique, number = struct.unpack_from("<IIQQ", request)
        body = request[40:]
        self.seen[NAMES.get(operation, "other")] += 1
        if operation == INIT:
            major, minor = struct.unpack_from("<II", body)
            self.reply(unique, struct.pack("<4I2H2I2H2I12H", major, min(minor, 31), 65536, 0, 12, 9,
                                           65536, 1, 1, 0, 0, 0, *[0] * 12))
        elif operation == LOOKUP:
            child = self.node(number)[0].get(body.split(b"\0")[0].decode())
            if child is None:
                self.reply(unique, error=ENOENT)
            else:
                # As in #132, the name `latest` has no lifetime. Every other name has one.
                lifetime = 0 if body.startswith(b"latest\0") else self.lifetime
                self.reply(unique, struct.pack("<4Q2I", child[0], 0, lifetime, self.lifetime, 0, 0)
                           + self.attributes(child[0]))
        elif operation == GETATTR:
            self.reply(unique, struct.pack("<QII", self.lifetime, 0, 0) + self.attributes(number))
        elif operation == READLINK:
            self.reply(unique, self.node(number)[0].encode())
        elif operation in (OPEN, OPENDIR):
            flags = FOPEN_KEEP_CACHE if operation == OPEN else self.folder_flags
            self.reply(unique, struct.pack("<QIi", 1, flags, 0))
        elif operation == READ:
            _, offset, size = struct.unpack_from("<QQI", body)
            self.reply(unique, self.node(number)[0][offset:offset + size])
        elif operation == READDIR:
            # One name in each reply, whose position in the sorted folder is where the next
            # reply goes on. Real listings do the same with more names.
            _, offset = struct.unpack_from("<QQ", body)
            names = sorted(self.node(number)[0].items())[offset:][:1]
            self.reply(unique, b"".join(
                (struct.pack("<QQII", child, offset + 1, len(name), 0) + name.encode()).ljust(
                    24 + (len(name) + 7) // 8 * 8, b"\0") for name, (child, _) in names))
        elif operation == STATFS:
            self.reply(unique, bytes(80))
        elif operation in (RELEASE, RELEASEDIR, FLUSH):
            self.reply(unique)
        elif operation not in (FORGET, BATCH_FORGET, INTERRUPT, DESTROY):
            self.reply(unique, error=ENOSYS)

    def notify(self, code, body):
        try:
            self.reply(0, body, -code)
            return "sent"
        except OSError as error:
            return os.strerror(error.errno)

    def obey(self, command):
        """Run one control command and return its JSON answer."""
        name, *arguments = command
        if name == "switch":
            self.version = 1
        elif name == "forget entry":
            entry, folder = arguments[0].encode(), (arguments[1:] or [ROOT])[0]
            return self.notify(NOTIFY_INVAL_ENTRY,
                               struct.pack("<QII", folder, len(entry), 0) + entry + b"\0")
        elif name == "forget all names":
            return self.notify(NOTIFY_INC_EPOCH, b"")
        elif name == "forget pages":
            return self.notify(NOTIFY_INVAL_INODE, struct.pack("<Qqq", arguments[0], 0, 0))
        seen = dict(self.seen)
        self.seen.clear()
        return seen

    def serve(self):
        ready = selectors.DefaultSelector()
        ready.register(self.device, selectors.EVENT_READ)
        ready.register(self.control, selectors.EVENT_READ)
        while True:
            for key, _ in ready.select():
                if key.fileobj is self.control:
                    command = self.control.recv(4096)
                    if not command:
                        return
                    self.control.send(json.dumps(self.obey(json.loads(command))).encode())
                else:
                    try:
                        self.answer(os.read(self.device, 1 << 20))
                    except FileNotFoundError:
                        pass  # The request was interrupted before it was read or answered.
                    except OSError:
                        return  # The filesystem was unmounted.


@contextmanager
def mounted(versions, lifetime, folder_flags=FOPEN_CACHE_DIR):
    """Serve VERSIONS from a second process, and yield the folder and its control function."""
    libc = ctypes.CDLL(None, use_errno=True)
    with tempfile.TemporaryDirectory(prefix="fuse-version-switch-") as folder:
        device = os.open("/dev/fuse", os.O_RDWR)
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        options = f"fd={device},rootmode=40000,user_id=0,group_id=0,default_permissions".encode()
        if libc.mount(b"probe", folder.encode(), b"fuse", MS_RDONLY_NOSUID_NODEV, options):
            raise OSError(ctypes.get_errno(), "cannot mount")
        try:
            # A second process, because a page fault holds the interpreter of the first.
            child = os.fork()
            if not child:
                ours.close()
                Filesystem(device, theirs, versions, lifetime, folder_flags).serve()
                os._exit(0)
            os.close(device)
            theirs.close()

            def control(*command):
                ours.send(json.dumps(command).encode())
                return json.loads(ours.recv(4096))

            yield Path(folder), control
        finally:
            libc.umount2(folder.encode(), MNT_DETACH)
            ours.close()
        os.waitpid(child, 0)


def told(action):
    """What ACTION returns, or the error that the caller of the system call would see."""
    try:
        return action()
    except OSError as error:
        return os.strerror(error.errno)


def page(data, number=0):
    return bytes(data[number * PAGE:(number + 1) * PAGE]).rstrip(b".").decode()


def first_page(path, folder=None):
    def read():
        descriptor = os.open(path, os.O_RDONLY, dir_fd=folder)
        try:
            return page(os.pread(descriptor, PAGE, 0))
        finally:
            os.close(descriptor)
    return told(read)


def say(what, value):
    print(f"- {what}: {value if isinstance(value, str) else json.dumps(value)}", flush=True)


def in_place(folder_flags, notify, lifetime=2):
    """One folder whose files change under the same names, as in #450."""
    print("\n## In place. Opened folders get "
          + ("CACHE_DIR, as on a mount today" if folder_flags == FOPEN_CACHE_DIR
             else "CACHE_DIR and KEEP_CACHE")
          + {None: ". The kernel is not told", "names": ". The kernel is told each name",
             "all": ". The kernel is told once to forget all names"}[notify]
          + f". It may keep names for {lifetime} s")
    with mounted(IN_PLACE, lifetime, folder_flags) as (top, control):
        for name in ("same", "changed", "gone", "replaced/inner", "kept/inner"):
            first_page(top / name)
        os.listdir(top)
        control("seen")
        os.listdir(top)
        say("a second listing of a folder comes from the kernel", "readdir" not in control("seen"))
        held = os.open(top / "changed", os.O_RDONLY)
        closed = os.open(top / "gone", os.O_RDONLY)
        mapping = mmap.mmap(closed, 0, prot=mmap.PROT_READ)
        os.close(closed)
        control("seen")
        inside = {name: os.open(top / name, os.O_RDONLY) for name in ("replaced", "kept")}
        listing = os.scandir(top)
        started = next(listing).name
        control("switch")
        if notify == "all":
            say("the answer to dropping all names", control("forget all names"))
        elif notify == "names":
            say("the answers to dropping the changed names and the listing",
                [control("forget entry", name) for name in ("changed", "gone", "replaced")]
                + [control("forget pages", number) for number in (ROOT, 35)])
            # A name below a folder that keeps its number is dropped there.
            say("the answer to dropping a name in the kept folder",
                control("forget entry", "inner", 35))
        # Names that may be kept for longer do not change again while this looks.
        for moment in ("at once", "later") if lifetime < 10 else ("at once",):
            if moment == "later":
                time.sleep(lifetime + 0.5)
            say(f"{moment}, files that changed, were removed, and were added",
                [first_page(top / name) for name in ("changed", "gone", "added")])
            say(f"{moment}, files in the replaced and in the kept folder",
                [first_page(top / name / "inner") for name in inside])
            say(f"{moment}, the top folder lists", sorted(os.listdir(top)))
        say("a listing that began before the switch, and continues by position in the new version",
            [started, *(entry.name for entry in listing)])
        say("the open file, a page that nobody had read", page(os.pread(held, PAGE, 2 * PAGE)))
        say("the mapping of the removed file, a page that nobody had read", page(mapping, 3))
        for name, folder in inside.items():
            os.fchdir(folder)
            say(f"a program inside the {name} folder reads, and finds its own path",
                [first_page("inner"), told(os.getcwd).replace(str(top), "MOUNT")])
        control("seen")
        mapping.close()
        time.sleep(0.1)
        say("the filesystem hears of a closed file only when its mapping ends",
            control("seen").get("release", 0) == 1)
        os.chdir("/")
        for descriptor in (held, *inside.values()):
            os.close(descriptor)


def latest(versions, kind):
    """A name `latest` that leads to another folder in every version, as in #132."""
    print(f"\n## {kind} `latest` that leads to the newest version, its name kept for 0 s")
    with mounted(versions, 60) as (top, control):
        entrance = top / "latest"
        first_page(entrance / "file")
        control("seen")
        for _ in range(10):
            first_page(entrance / "file")
        say("ten more opens through `latest` ask the filesystem for", control("seen"))
        folder = os.open(entrance, os.O_RDONLY)
        inner = os.open(entrance / "folder", os.O_RDONLY)
        listing = os.scandir(entrance)
        started = next(listing).name
        os.chdir(entrance)
        control("switch")
        say("a new path through `latest`", first_page(entrance / "file"))
        say("the same name from a folder that was open", first_page("file", folder))
        say("a name that nobody had looked up, from the open folder",
            first_page("folder/inner", folder))
        say("the working directory reads", first_page("file"))
        say("its own path", told(os.getcwd).replace(str(top), "MOUNT"))
        say("`..` from the working directory lists", told(lambda: os.listdir("..")))
        os.fchdir(inner)
        say("the path of a folder below it", told(os.getcwd).replace(str(top), "MOUNT"))
        say("`..` from there reads", first_page("../file"))
        say("a file opened by that path and the name `inner`",
            told(lambda: first_page(Path(os.getcwd(), "inner"))))
        say("a listing that began before the switch", [started, *(entry.name for entry in listing)])
        os.chdir("/")
        os.close(folder)
        os.close(inner)


def main():
    if sys.platform != "linux" or os.geteuid() != 0:
        raise SystemExit("fuse-version-switch: run it on Linux as root")
    print(f"Linux {platform.release()}")
    in_place(FOPEN_CACHE_DIR, notify=None)
    in_place(FOPEN_CACHE_DIR | FOPEN_KEEP_CACHE, notify=None)
    in_place(FOPEN_CACHE_DIR | FOPEN_KEEP_CACHE, notify="names")
    in_place(FOPEN_CACHE_DIR | FOPEN_KEEP_CACHE, notify="all", lifetime=60)
    latest(LATEST_FOLDER, "A folder")
    latest(LATEST_LINK, "A symbolic link")


if __name__ == "__main__":
    main()
