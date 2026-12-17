#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0
#
# Capability probe for a read-only GranaryFS mount, run by hand; results are
# recorded in docs/mount-capability-profile.md. Root, Linux, /dev/fuse, gcc,
# Python 3 headers, a JDK, openssl, and port 18443 free on 127.0.0.1.
#   mount-capability-probe.sh <directory holding gran and granary-server>
# GRANARY_PROBE_FILES=N (default 0) adds N 64-byte files, 100 per directory,
# to measure mount startup and peak RSS on a larger tree.
# Requires bash: shutdown reads its job table, as scripts/granary-demo.sh does.
set -eu
unset JAVA_TOOL_OPTIONS
umask 077
[ "$#" -eq 1 ] || { echo "usage: $0 <directory holding gran and granary-server>" >&2; exit 2; }
bin=$(cd "$1" && pwd)
gran=$bin/gran server=$bin/granary-server
for b in "$gran" "$server"; do [ -f "$b" ] && [ -x "$b" ] || { echo "not an executable file: $b" >&2; exit 2; }; done
work=$(mktemp -d)
view=$work/view
server_pid='' mount_pid='' holder_pid='' failures=0

# Shutdown follows stop_server in scripts/granary-demo.sh: a child counts as
# gone once it has left this shell's job table, since kill -0 still succeeds
# on an unreaped child.
job_gone() {
    local listing
    jobs >/dev/null || return 1
    listing=$(jobs -p) || return 1
    ! printf '%s\n' "$listing" | grep -qx -- "$1"
}
# Wait up to $2 tenths of a second for job $1 to exit.
wait_gone() {
    local n=0
    while ! job_gone "$1"; do
        [ "$n" -lt "$2" ] || return 1
        n=$((n + 1)); sleep 0.1
    done
}
# SIGTERM, then SIGKILL after $2 tenths of a second; returns the exit status.
stop_job() {
    local status=0
    kill -TERM "$1" 2>/dev/null || :
    if ! wait_gone "$1" "$2"; then
        echo "pid $1 did not exit after SIGTERM; sending SIGKILL" >&2
        kill -KILL "$1" 2>/dev/null || :
    fi
    wait "$1" || status=$?
    return "$status"
}
# Prints the options of the FUSE mount at $1, or fails if there is none.
# Field 5 of mountinfo is decoded as mountinfo_unescape in
# crates/granary-cli/src/attach/mount_table.rs decodes it (\ooo with a first
# digit 0-3 becomes that byte) and compared with the path as bytes.
mount_options() {
    python3 -I - "$1" <<'PY'
import os, re, sys
target = os.fsencode(sys.argv[1])
def unescape(field):
    return re.sub(rb"\\([0-3][0-7][0-7])", lambda m: bytes([int(m.group(1), 8)]), field)
with open("/proc/self/mountinfo", "rb") as f:
    for line in f.read().split(b"\n"):
        head, sep, tail = line.partition(b" - ")
        fields, rest = head.split(b" "), tail.split(b" ")
        fstype = rest[0]
        if sep and len(fields) >= 6 and len(rest) >= 3 and unescape(fields[4]) == target \
                and (fstype == b"fuse" or fstype.startswith(b"fuse.")):
            print(fields[5].decode(), fstype.decode(), rest[2].decode())
            sys.exit(0)
sys.exit(1)
PY
}
cleanup() {
    if [ -n "$holder_pid" ]; then stop_job "$holder_pid" 20 || :; fi
    # --shutdown-bound defaults to 30 s.
    if [ -n "$mount_pid" ]; then stop_job "$mount_pid" 350 || :; fi
    if mount_options "$view" >/dev/null 2>&1; then umount -l -- "$view" || :; fi
    if [ -n "$server_pid" ]; then stop_job "$server_pid" 100 || :; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
result() { printf '%-34s %s\n' "$1" "$2"; }
fail() { result "$1" "FAILED: $2"; failures=$((failures + 1)); }
check() { local name=$1 out; shift; if out=$("$@" 2>&1); then result "$name" "ok: $out"; else fail "$name" "$out"; fi; }
expect() { if [ "$2" = "$3" ]; then result "$1" "$2"; else fail "$1" "${2:-nothing} (expected $3)"; fi; }
generation() { case $(sha256sum < "$1" | cut -d' ' -f1) in "$gen1") echo gen1 ;; "${gen2:-}") echo gen2 ;; *) echo neither ;; esac; }
# Prints the errno of creating ($1 = create) or of stat on ($1 = stat) the
# path $2, or 0 on success. The create is the probe scripts/unit-check.sh
# runs against its read-only mount.
errno_of() {
    python3 -I - "$1" "$2" <<'PY'
import os, sys
op, path = sys.argv[1:]
try:
    if op == "create":
        os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o644))
    else:
        os.stat(path)
    print(0)
except OSError as e:
    print(e.errno)
PY
}
now_ms() { date +%s%3N; }

HOME=$work/home; export HOME; mkdir "$HOME"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -out "$work/cert.pem" -keyout "$work/key.pem" 2>/dev/null
pin="sha256/$(openssl x509 -in "$work/cert.pem" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64 -A)"
endpoint=https://127.0.0.1:18443
GRANARY_STORE=memory: GRANARY_LISTEN=127.0.0.1:18443 GRANARY_ALLOW_UNAUTHENTICATED_WRITES=true \
    GRANARY_TLS_CERT="$work/cert.pem" GRANARY_TLS_KEY="$work/key.pem" RUST_LOG=info \
    "$server" > "$work/server.log" 2>&1 &
server_pid=$!
for _ in $(seq 100); do grep -Fq '"addr":"127.0.0.1:18443"' "$work/server.log" && break; sleep 0.1; done
grep -Fq '"addr":"127.0.0.1:18443"' "$work/server.log" || { cat "$work/server.log" >&2; exit 1; }

# Source tree: an ELF linked to a shared library by $ORIGIN rpath, a Python
# C extension, a class file and a jar, and an 8 MiB file for mmap.
src=$work/source; mkdir -p "$src/bin" "$src/lib" "$src/py" "$src/java" "$src/data" "$work/build"
printf 'const char *greet(void) { return "hello from libgreet"; }\n' > "$work/build/greet.c"
printf '#include <stdio.h>\nconst char *greet(void);\nint main(void) { puts(greet()); return 0; }\n' > "$work/build/hello.c"
gcc -shared -fPIC -o "$src/lib/libgreet.so" "$work/build/greet.c"
gcc -o "$src/bin/hello" "$work/build/hello.c" -L"$src/lib" -lgreet -Wl,-rpath,\$ORIGIN/../lib
cat > "$work/build/mod.c" <<'C'
#include <Python.h>
static PyObject *greet(PyObject *self, PyObject *args) { return PyUnicode_FromString("hello from greetmod"); }
static PyMethodDef methods[] = {{"greet", greet, METH_NOARGS, NULL}, {NULL, NULL, 0, NULL}};
static struct PyModuleDef module = {PyModuleDef_HEAD_INIT, "greetmod", NULL, -1, methods};
PyMODINIT_FUNC PyInit_greetmod(void) { return PyModule_Create(&module); }
C
py_inc=$(python3 -c 'import sysconfig; print(sysconfig.get_paths()["include"])')
py_ext=$(python3 -c 'import sysconfig; print(sysconfig.get_config_var("EXT_SUFFIX"))')
gcc -shared -fPIC -I"$py_inc" -o "$src/py/greetmod$py_ext" "$work/build/mod.c"
printf 'public class Hello { public static void main(String[] a) { System.out.println("hello from the JVM"); } }\n' > "$work/build/Hello.java"
javac -d "$src/java" "$work/build/Hello.java"
printf 'Main-Class: Hello\n' > "$work/build/manifest"
jar cfm "$src/java/hello.jar" "$work/build/manifest" -C "$src/java" Hello.class
head -c 8388608 /dev/urandom > "$src/data/blob"
gen1=$(sha256sum < "$src/data/blob" | cut -d' ' -f1)
python3 - "$src/tree" "${GRANARY_PROBE_FILES:-0}" <<'PY'
import os, sys
root, count = sys.argv[1], int(sys.argv[2])
for i in range(count):
    d = os.path.join(root, f"d{i // 100:05}")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, f"f{i % 100:02}"), "wb") as f:
        f.write(i.to_bytes(8, "big") * 8)
PY
result "files published" "$(find "$src" -type f | wc -l)"

publish() {
    "$gran" publish "$work/store" "$src" example --publish-mode legacy-server \
        --endpoint "$endpoint" --pin "$pin" --key-seed "$HOME/seed" > "$work/publish.log" 2>&1 ||
        { cat "$work/publish.log" >&2; exit 1; }
}
publish
key=$(sed -n 's/^generated publishing key: \([0-9a-f]\{64\}\)$/\1/p' "$work/publish.log")

mkdir "$view" "$work/cache"
start_mount() {
    local t0 n; t0=$(now_ms)
    "$gran" --log-filter warn,granary_client::event=info mount example "$view" --endpoint "$endpoint" --pin "$pin" \
        --root-key "ed25519:$key" --cache-dir "$work/cache" --foreground > "$work/mount.log" 2>&1 &
    mount_pid=$!
    for _ in $(seq 300); do
        mount_options "$view" > "$work/options" && break
        job_gone "$mount_pid" && break
        sleep 0.01
    done
    [ -s "$work/options" ] || { cat "$work/mount.log"; exit 1; }
    result "mount ready" "$(( $(now_ms) - t0 )) ms from launch"
    result "mount options" "$(cat "$work/options")"
    rm -f -- "$work/options"
    # Store requests during open, from the mount's own startup counters.
    result "mount startup requests" "$(awk '/preamble counters before the read phase/ {
        for (i = 1; i <= NF; i++) if ($i ~ /^(head_root_requests|head_max_seq_requests|wants_meta|wants_bin|cache_hits|origin_requests)=/) printf "%s ", $i
    }' "$work/mount.log")"
}
stop_mount() {
    local status=0
    result "gran mount peak RSS" "$(awk '/^VmHWM/ {print $2, $3}' "/proc/$mount_pid/status")"
    stop_job "$mount_pid" 350 || status=$?
    mount_pid=
    # 0 is a clean shutdown; see mount_exit_code in crates/granary-cli/src/attach.rs.
    expect "gran mount exit status" "$status" 0
}

start_mount
check "exec ELF via rpath library" "$view/bin/hello"
check "exec ELF via explicit ld.so" "$(readelf -l "$src/bin/hello" | sed -n 's/.*interpreter: \(.*\)]/\1/p')" "$view/bin/hello"
check "dlopen shared library" python3 -I -c 'import ctypes, sys; l = ctypes.CDLL(sys.argv[1]); l.greet.restype = ctypes.c_char_p; print(l.greet().decode())' "$view/lib/libgreet.so"
check "Python C extension import" python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import greetmod; print(greetmod.greet())' "$view/py"
check "JVM class path" java -cp "$view/java" Hello
check "JVM jar" java -jar "$view/java/hello.jar"
check "mmap read (8 MiB)" python3 -I -c 'import hashlib, mmap, sys; f = open(sys.argv[1], "rb"); m = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ); sys.exit("MISMATCH") if hashlib.sha256(m).hexdigest() != sys.argv[2] else print("sha256 matches")' "$view/data/blob" "$gen1"
# 30 is EROFS, the errno scripts/unit-check.sh expects.
expect "create refused with EROFS" "$(errno_of create "$view/written")" 30

# Hold a descriptor and a mapping across a second publication. Both sides
# wait with a deadline, and this script stops waiting if the holder exits.
python3 -I - "$view/data/blob" "$gen1" "$work/go" "$work/ready" > "$work/holder.out" 2>&1 <<'PY' &
import hashlib, mmap, os, sys, time
path, want, go, ready = sys.argv[1:]
f = open(path, "rb"); m = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ)
open(ready, "w").close()
deadline = time.monotonic() + 300
while not os.path.exists(go):
    if time.monotonic() > deadline:
        sys.exit("no go signal within 300 s")
    time.sleep(0.05)
f.seek(0)
print("held fd", "gen1" if hashlib.sha256(f.read()).hexdigest() == want else "CHANGED")
print("held mapping", "gen1" if hashlib.sha256(m).hexdigest() == want else "CHANGED")
PY
holder_pid=$!
for _ in $(seq 300); do [ -e "$work/ready" ] && break; job_gone "$holder_pid" && break; sleep 0.1; done
[ -e "$work/ready" ] || fail "holder ready" "$(cat "$work/holder.out")"
head -c 8388608 /dev/urandom > "$src/data/blob"; printf 'second\n' > "$src/data/new-in-gen2"
gen2=$(sha256sum < "$src/data/blob" | cut -d' ' -f1)
publish
: > "$work/go"
holder_status=0
if ! wait_gone "$holder_pid" 600; then kill -KILL "$holder_pid" 2>/dev/null || :; fi
wait "$holder_pid" || holder_status=$?
holder_pid=
expect "holder exit status" "$holder_status" 0
expect "held descriptor after publish" "$(sed -n 's/^held fd //p' "$work/holder.out")" gen1
expect "held mapping after publish" "$(sed -n 's/^held mapping //p' "$work/holder.out")" gen1
# A read-only mount serves the revision it resolved at startup.
expect "new open after publish" "$(generation "$view/data/blob")" gen1
# 2 is ENOENT; any other errno is a failure, not "not visible".
expect "new name after publish (errno)" "$(errno_of stat "$view/data/new-in-gen2")" 2
stop_mount
start_mount
expect "after remount" "$(generation "$view/data/blob")" gen2
expect "new name after remount" "$(cat "$view/data/new-in-gen2" 2>&1)" second
check "exec after remount" "$view/bin/hello"
stop_mount
[ "$failures" -eq 0 ] || { echo "$failures check(s) FAILED" >&2; exit 1; }
