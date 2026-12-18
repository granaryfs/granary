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
# scripts/test-mount-capability-probe.py tests its shutdown, bounds and log reading.
set -eu
unset JAVA_TOOL_OPTIONS
umask 077
[ "$#" -eq 1 ] || { echo "usage: $0 <directory holding gran and granary-server>" >&2; exit 2; }
bin=$(cd "$1" && pwd)
gran=$bin/gran server=$bin/granary-server
for b in "$gran" "$server"; do [ -f "$b" ] && [ -x "$b" ] || { echo "not an executable file: $b" >&2; exit 2; }; done
work=$(mktemp -d)
# Kernel mount paths are physical, so compare and detach through the
# physical path of the work directory.
physical=$(CDPATH='' cd -P -- "$work" && pwd -P) || { rmdir -- "$work"; exit 1; }
work=$physical
view=$work/view
server_pid='' mount_pid='' holder_pid='' failures=0

# Shutdown follows stop_server in scripts/granary-demo.sh: a child counts as
# gone once it has left this shell's job table, since kill -0 still succeeds
# on an unreaped child.
# Fails, and never reports the job gone, when the job table or grep fails.
job_gone() {
    local listing status=0
    jobs >/dev/null || return 2
    listing=$(jobs -p) || return 2
    printf '%s\n' "$listing" | grep -qx -- "$1" || status=$?
    case $status in
        0) return 1 ;;
        1) return 0 ;;
        *) echo "job_gone: grep failed with status $status for pid $1" >&2; return 2 ;;
    esac
}
# Wait up to $2 tenths of a second for job $1 to exit.
wait_gone() {
    local n=0
    while ! job_gone "$1"; do
        [ "$n" -lt "$2" ] || return 1
        n=$((n + 1)); sleep 0.1
    done
}
# SIGKILL, then wait up to 5 s for job $1 to leave the job table, as
# stop_server in scripts/granary-demo.sh does. The job is reaped only once it
# has gone, so a job that survives never blocks this script. Fails if it is
# still listed.
kill_job() {
    local budget=50
    # A job can exit between the last poll and this attempt.
    kill -KILL "$1" 2>/dev/null || budget=0
    if wait_gone "$1" "$budget"; then
        wait "$1" || :
        return 0
    fi
    if [ "$budget" -eq 0 ]; then
        echo "could not send SIGKILL to pid $1" >&2
    else
        echo "could not verify that pid $1 exited after SIGKILL" >&2
    fi
    return 1
}
# SIGTERM, then SIGKILL after $2 tenths of a second. Returns the exit status
# of a job that exited by the deadline, and 1 otherwise, also when SIGKILL
# ended it. Callers clear a pid only once job_gone reports it.
stop_job() {
    local status=0
    kill -TERM "$1" 2>/dev/null || :
    if ! wait_gone "$1" "$2"; then
        echo "pid $1 did not exit after SIGTERM; sending SIGKILL" >&2
        kill_job "$1" || :
        return 1
    fi
    wait "$1" || status=$?
    return "$status"
}
# Prints the options of the FUSE mount at $1. Exits 3 if no row matches;
# any other failure means the mount table could not be read.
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
sys.exit(3)
PY
}
# Every step runs even if an earlier one fails; a failed step makes the exit
# status nonzero. The work directory is removed only once nothing is
# mounted on the view.
cleanup() {
    local status=$? kept='' listed=0
    if [ -n "$holder_pid" ]; then stop_job "$holder_pid" 20 || status=1; fi
    # --shutdown-bound defaults to 30 s.
    if [ -n "$mount_pid" ]; then stop_job "$mount_pid" 350 || status=1; fi
    mount_options "$view" >/dev/null || listed=$?
    if [ "$listed" -eq 0 ]; then
        # As scripts/blocked-stderr.sh does, bound the lazy detach.
        timeout -s KILL 5 umount -l -- "$view" || echo "cleanup could not detach $view" >&2
        listed=0
        mount_options "$view" >/dev/null || listed=$?
        if [ "$listed" -eq 0 ]; then
            echo "cleanup left a mount on $view; keeping $work" >&2
            kept=1 status=1
        fi
    fi
    if [ "$listed" -ne 0 ] && [ "$listed" -ne 3 ]; then
        echo "cleanup could not read the mount table (status $listed); keeping $work" >&2
        kept=1 status=1
    fi
    if [ -n "$server_pid" ]; then stop_job "$server_pid" 100 || status=1; fi
    if [ -z "$kept" ]; then rm -rf -- "$work"; fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
result() { printf '%-34s %s\n' "$1" "$2"; }
fail() { result "$1" "FAILED: $2"; failures=$((failures + 1)); }
# Runs check $1 as the command after it, bounded as run_bounded in
# scripts/unit-check.sh bounds its checks; the output goes to
# $work/check.out. A stall ends the probe, since the mount no longer answers.
bounded() {
    local name=$1 status=0
    shift
    timeout -k 5 30 "$@" >"$work/check.out" 2>&1 || status=$?
    case $status in
        124 | 137)
            fail "$name" "no answer within 30 s (timeout status $status)"
            echo "$name stalled; stopping the probe" >&2
            exit 1
            ;;
    esac
    return "$status"
}
check() {
    local name=$1
    shift
    if bounded "$name" "$@"; then result "$name" "ok: $(cat "$work/check.out")"; else fail "$name" "$(cat "$work/check.out")"; fi
}
expect() { if [ "$2" = "$3" ]; then result "$1" "$2"; else fail "$1" "${2:-nothing} (expected $3)"; fi; }
# Sets gen to the generation of the file at $2, read as check $1.
generation() {
    # The child shell expands its own $1: the file is its standard input.
    local hash_stdin="exec sha256sum < \"\$1\""
    if bounded "$1" bash -c "$hash_stdin" _ "$2"; then
        case $(cut -d' ' -f1 "$work/check.out") in "$gen1") gen=gen1 ;; "${gen2:-}") gen=gen2 ;; *) gen=neither ;; esac
    else
        gen="read failed: $(cat "$work/check.out")"
    fi
}
# Check $1 passes when the command after $2 exits 0 and prints $2; a
# nonzero status fails it whatever the command printed.
expect_output() {
    local name=$1 want=$2 status=0
    shift 2
    bounded "$name" "$@" || status=$?
    if [ "$status" -ne 0 ]; then
        fail "$name" "exit status $status: $(cat "$work/check.out")"
    else
        expect "$name" "$(cat "$work/check.out")" "$want"
    fi
}
# Prints the errno of creating (argument create) or of stat on (argument
# stat) a path, or 0 on success. The create is the probe
# scripts/unit-check.sh runs against its read-only mount.
errno_py='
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
'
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
if count < 0:
    raise SystemExit("GRANARY_PROBE_FILES must be a nonnegative integer")
for i in range(count):
    d = os.path.join(root, f"d{i // 100:05}")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, f"f{i % 100:02}"), "wb") as f:
        f.write(i.to_bytes(8, "big") * 8)
PY
# One byte per file, so a name with a newline counts once.
if find "$src" -type f -printf . > "$work/file-count"; then
    result "files published" "$(wc -c < "$work/file-count")"
else
    fail "files published" "find failed"
fi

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
    # Telemetry goes to stderr unless a log file is configured (see
    # crates/granary-cli/src/main.rs), so with no log file or log
    # configuration and text format the startup counters reach mount.log in
    # the form stop_mount reads. GRANARY_NO_MANIFEST_PREFETCH is unset so the
    # mount keeps the default startup prefetch the profile measures.
    env -u GRANARY_LOG_FILE -u GRANARY_LOG_CONFIG -u GRANARY_NO_MANIFEST_PREFETCH "$gran" --log-format text \
        --log-filter warn,granary_client::event=info mount example "$view" --endpoint "$endpoint" --pin "$pin" \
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
}
# The six store-request counters from the mount's startup event, all on one
# record; the last complete record wins. Fails if there is none.
startup_counters() {
    awk '
        index($0, "event=\"client.mount.startup.preamble.counters.before.the.read.phase\"") {
            split("", seen); out = ""; n = 0
            for (i = 1; i <= NF; i++)
                if ($i ~ /^(head_root_requests|head_max_seq_requests|origin_requests|wants_bin|wants_meta|cache_hits)=[0-9]+$/) {
                    split($i, kv, "=")
                    if (!(kv[1] in seen)) { seen[kv[1]] = 1; out = out (n ? " " : "") $i; n++ }
                }
            if (n == 6) line = out
        }
        END { if (line == "") exit 1; print line }' "$work/mount.log"
}
stop_mount() {
    local status=0 rss counters
    if rss=$(awk '$1 == "VmHWM:" && $2 ~ /^[0-9]+$/ && $3 == "kB" {print $2, $3}' "/proc/$mount_pid/status") && [ -n "$rss" ]; then
        result "gran mount peak RSS" "$rss"
    else
        fail "gran mount peak RSS" "VmHWM missing or unreadable"
    fi
    stop_job "$mount_pid" 350 || status=$?
    if job_gone "$mount_pid"; then mount_pid=; fi
    # 0 is a clean shutdown; see mount_exit_code in crates/granary-cli/src/attach.rs.
    expect "gran mount exit status" "$status" 0
    if [ "$status" -ne 0 ]; then
        echo "gran mount did not shut down cleanly; stopping the probe" >&2
        exit 1
    fi
    # Store requests during open, read once the mount has exited, so its log
    # is complete.
    if counters=$(startup_counters) && [ -n "$counters" ]; then
        result "mount startup requests" "$counters"
    else
        fail "mount startup requests" "startup counters missing or incomplete in the mount log"
    fi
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
expect_output "create refused with EROFS" 30 python3 -I -c "$errno_py" create "$view/written"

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
if ! wait_gone "$holder_pid" 600; then
    echo "the holder did not exit within 60 s of the go signal" >&2
    if kill_job "$holder_pid"; then holder_pid=; fi
    exit 1
fi
wait "$holder_pid" || holder_status=$?
holder_pid=
expect "holder exit status" "$holder_status" 0
expect "held descriptor after publish" "$(sed -n 's/^held fd //p' "$work/holder.out")" gen1
expect "held mapping after publish" "$(sed -n 's/^held mapping //p' "$work/holder.out")" gen1
# A read-only mount serves the revision it resolved at startup.
generation "new open after publish" "$view/data/blob"
expect "new open after publish" "$gen" gen1
# 2 is ENOENT; any other errno is a failure, not "not visible".
expect_output "new name after publish (errno)" 2 python3 -I -c "$errno_py" stat "$view/data/new-in-gen2"
stop_mount
start_mount
generation "after remount" "$view/data/blob"
expect "after remount" "$gen" gen2
expect_output "new name after remount" second cat -- "$view/data/new-in-gen2"
check "exec after remount" "$view/bin/hello"
stop_mount
[ "$failures" -eq 0 ] || { echo "$failures check(s) FAILED" >&2; exit 1; }
