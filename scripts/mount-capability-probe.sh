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
set -eu
unset JAVA_TOOL_OPTIONS
umask 077
bin=$(cd "$1" && pwd)
PATH="$bin:$PATH"
work=$(mktemp -d)
server_pid='' mount_pid='' holder_pid='' failures=0
cleanup() {
    [ -n "$holder_pid" ] && kill "$holder_pid" 2>/dev/null || :
    [ -n "$mount_pid" ] && { kill -TERM "$mount_pid" 2>/dev/null; wait "$mount_pid" || :; }
    [ -n "$server_pid" ] && { kill -TERM "$server_pid" 2>/dev/null; wait "$server_pid" || :; }
    rm -rf -- "$work"
}
trap cleanup EXIT
result() { printf '%-34s %s\n' "$1" "$2"; }
fail() { result "$1" "FAILED: $2"; failures=$((failures + 1)); }
check() { local name=$1 out; shift; if out=$("$@" 2>&1); then result "$name" "ok: $out"; else fail "$name" "$out"; fi; }
expect() { if [ "$2" = "$3" ]; then result "$1" "$2"; else fail "$1" "$2"; fi; }
generation() { case $(sha256sum < "$1" | cut -d' ' -f1) in "$gen1") echo gen1 ;; "${gen2:-}") echo gen2 ;; *) echo neither ;; esac; }
now_ms() { date +%s%3N; }

HOME=$work/home; export HOME; mkdir "$HOME"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -out "$work/cert.pem" -keyout "$work/key.pem" 2>/dev/null
pin="sha256/$(openssl x509 -in "$work/cert.pem" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64 -A)"
endpoint=https://127.0.0.1:18443
GRANARY_STORE=memory: GRANARY_LISTEN=127.0.0.1:18443 GRANARY_ALLOW_UNAUTHENTICATED_WRITES=true \
    GRANARY_TLS_CERT="$work/cert.pem" GRANARY_TLS_KEY="$work/key.pem" RUST_LOG=info \
    granary-server > "$work/server.log" 2>&1 &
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
    gran publish "$work/store" "$src" example --publish-mode legacy-server \
        --endpoint "$endpoint" --pin "$pin" --key-seed "$HOME/seed" > "$work/publish.log" 2>&1 ||
        { cat "$work/publish.log" >&2; exit 1; }
}
publish
key=$(sed -n 's/^generated publishing key: \([0-9a-f]\{64\}\)$/\1/p' "$work/publish.log")

view=$work/view; mkdir "$view" "$work/cache"
mounted() { awk -v v="$view" '$5 == v && $0 ~ / - fuse/ {f=1} END {exit !f}' /proc/self/mountinfo; }
start_mount() {
    local t0; t0=$(now_ms)
    gran --log-filter warn mount example "$view" --endpoint "$endpoint" --pin "$pin" \
        --root-key "ed25519:$key" --cache-dir "$work/cache" --foreground > "$work/mount.log" 2>&1 &
    mount_pid=$!
    for _ in $(seq 300); do mounted && break; sleep 0.01; done
    mounted || { cat "$work/mount.log"; exit 1; }
    result "mount ready" "$(( $(now_ms) - t0 )) ms from launch"
    result "mount options" "$(awk -v v="$view" '$5 == v {print $6, $9, $10}' /proc/self/mountinfo)"
}
stop_mount() {
    result "gran mount peak RSS" "$(awk '/^VmHWM/ {print $2, $3}' "/proc/$mount_pid/status")"
    kill -TERM "$mount_pid"; wait "$mount_pid" || :; mount_pid=
}

start_mount
check "exec ELF via rpath library" "$view/bin/hello"
check "exec ELF via explicit ld.so" "$(readelf -l "$src/bin/hello" | sed -n 's/.*interpreter: \(.*\)]/\1/p')" "$view/bin/hello"
check "dlopen shared library" python3 -c "import ctypes; l=ctypes.CDLL('$view/lib/libgreet.so'); l.greet.restype=ctypes.c_char_p; print(l.greet().decode())"
check "Python C extension import" python3 -c "import sys; sys.path.insert(0, '$view/py'); import greetmod; print(greetmod.greet())"
check "JVM class path" java -cp "$view/java" Hello
check "JVM jar" java -jar "$view/java/hello.jar"
check "mmap read (8 MiB)" python3 -c "import mmap,hashlib,sys; f=open('$view/data/blob','rb'); m=mmap.mmap(f.fileno(),0,prot=mmap.PROT_READ); sys.exit('MISMATCH') if hashlib.sha256(m).hexdigest()!='$gen1' else print('sha256 matches')"
if touch "$view/written" 2>"$work/touch.err"; then fail "write refused" "write succeeded"; else result "write refused" "ok: $(cat "$work/touch.err")"; fi

# Hold a descriptor and a mapping across a second publication.
mkfifo "$work/go" "$work/ready"
python3 - "$view/data/blob" "$gen1" "$work/go" "$work/ready" > "$work/holder.out" 2>&1 <<'PY' &
import hashlib, mmap, sys
path, want, go, ready = sys.argv[1:]
f = open(path, "rb"); m = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ)
open(ready, "w").close()
open(go).read()
f.seek(0)
print("held fd", "gen1" if hashlib.sha256(f.read()).hexdigest() == want else "CHANGED")
print("held mapping", "gen1" if hashlib.sha256(m).hexdigest() == want else "CHANGED")
PY
holder_pid=$!
cat "$work/ready" > /dev/null
head -c 8388608 /dev/urandom > "$src/data/blob"; printf 'second\n' > "$src/data/new-in-gen2"
gen2=$(sha256sum < "$src/data/blob" | cut -d' ' -f1)
publish
echo go > "$work/go"; wait "$holder_pid" || :; holder_pid=
expect "held descriptor after publish" "$(sed -n 's/^held fd //p' "$work/holder.out")" gen1
expect "held mapping after publish" "$(sed -n 's/^held mapping //p' "$work/holder.out")" gen1
# A read-only mount serves the revision it resolved at startup.
expect "new open after publish" "$(generation "$view/data/blob")" gen1
if [ -e "$view/data/new-in-gen2" ]; then fail "new name after publish" visible; else result "new name after publish" "not visible"; fi
stop_mount
start_mount
expect "after remount" "$(generation "$view/data/blob")" gen2
check "exec after remount" "$view/bin/hello"
stop_mount
[ "$failures" -eq 0 ] || { echo "$failures check(s) FAILED" >&2; exit 1; }
