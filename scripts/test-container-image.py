#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Try the bundled CLI, signed publication, and an optional FUSE mount."""

import argparse
import base64
import hashlib
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

ENDPOINT = 'https://127.0.0.1:8443'
PUBLISH = r'''
test "$(id -u)" = 65532
HOME=$(mktemp -d)
export HOME
mkdir "$HOME/source"
printf 'Hello from Granary\n' > "$HOME/source/hello"
gran publish "$HOME/store" "$HOME/source" example --publish-mode legacy-server \
  --endpoint "$1" --pin "$2" --key-seed "$HOME/seed"
'''
# Mount-table probes for READ_MOUNT. The image holds no tool that prints parsed
# mount rows, so awk applies the rules of mountinfo_rows_at in granary-fuse, and
# test-container-image-probe.py holds it to that parser's own seeds. A table that
# cannot be read, holds no row, or has a line that is not a complete mountinfo row
# stops the script, and so does a scan that fails or does not report every line:
# treating any of these as "not mounted" would pass the shutdown check without
# looking. Only a scan that read every line and found no match answers "not mounted".
MOUNT_PROBE = r'''
# The trailing dot keeps the final newline, which a complete table ends with.
mount_table() {
    if ! table=$(cat "$mountinfo" && printf .) || test "$table" = .; then
        echo "Could not read the mount table $mountinfo" >&2
        exit 1
    fi
    table=${table%.}
}

# scan_mounts VIEW fuse|ro: 0 when a FUSE filesystem (fuse) or a mount with the ro
# option (ro) is at VIEW, 1 when every row parsed and none matched. A row has
# decimal mount and parent ids, a major:minor device, a root, an absolute mount
# point whose backslashes each open a \ooo escape and options that begin with ro
# or rw, before a bare "-" and at least three more fields. The table ends with a
# newline. awk reports "scanned LINES FOUND" and exits 0; any other exit or report,
# or a line count that differs from the table's, stops the script.
scan_mounts() {
    if test -z "$1"; then
        echo "scan_mounts needs a view" >&2
        exit 1
    fi
    mount_table
    lines=$(( $(printf %s "$table" | wc -l) ))
    scan=0
    result=$(printf %s. "$table" | view=$1 want=$2 LC_ALL=C awk -F '[ ]' '
    function id(field) { return field ~ /^[0-9]+$/ && field + 0 <= 4294967295 }
    # Whether FIELD decodes to the view. Sets bad on a malformed escape. No path
    # holds a NUL, so a field that decodes to one names no view.
    function names_view(field, path, at, octal, nul) {
        while ((at = index(field, "\\")) > 0) {
            octal = substr(field, at + 1, 3)
            if (octal !~ /^[0-3][0-7][0-7]$/) { bad = 1; return 0 }
            if (octal == "000") nul = 1
            else path = path substr(field, 1, at - 1) sprintf("%c",
                substr(octal, 1, 1) * 64 + substr(octal, 2, 1) * 8 + substr(octal, 3, 1))
            field = substr(field, at + 4)
        }
        return !nul && path field == ENVIRON["view"]
    }
    # The dot after the final newline is the whole last record.
    ended { bad = 1; exit }
    $0 == "." { ended = 1; next }
    $0 == "" { next }
    {
        sep = 0
        for (i = 1; i <= NF; i++) if ($i == "-") { sep = i; break }
        at_view = names_view($5)
        if (bad || sep < 7 || NF < sep + 3 || !id($1) || !id($2) ||
            split($3, device, ":") != 2 || !id(device[1]) || !id(device[2]) ||
            $4 == "" || $5 !~ /^\// || $6 !~ /^r[ow](,|$)/) { bad = 1; exit }
        rows++
        if (at_view && (ENVIRON["want"] == "ro" ? $6 ~ /^ro/ : $(sep + 1) ~ /^fuse(\.|$)/)) found = 1
    } END {
        if (bad || !ended || !rows) exit 3
        print "scanned", NR - 1, found + 0
    }') || scan=$?
    case $scan:$result in
        "0:scanned $lines 1") return 0 ;;
        "0:scanned $lines 0") return 1 ;;
    esac
    echo "Could not scan the mount table $mountinfo (awk exited $scan)" >&2
    exit 1
}

mounted() {
    scan_mounts "$1" fuse
}

mounted_read_only() {
    scan_mounts "$1" ro
}
'''
READ_MOUNT = 'mountinfo=/proc/self/mountinfo\n' + MOUNT_PROBE + r'''
test -c /dev/fuse
scratch=$(mktemp -d)
mkdir "$scratch/view" "$scratch/cache"
gran mount example "$scratch/view" --endpoint "$1" --pin "$2" \
  --root-key "$3" --cache-dir "$scratch/cache" --foreground >&2 &
reader=$!
trap 'kill -TERM "$reader" 2>/dev/null || :; wait "$reader" || :' EXIT

attempt=0
until mounted "$scratch/view"; do
    if ! kill -0 "$reader" 2>/dev/null || test "$attempt" -ge 50; then
        echo "GranaryFS FUSE mount did not come up" >&2
        exit 1
    fi
    attempt=$((attempt + 1))
    sleep 0.1
done
if ! mounted_read_only "$scratch/view"; then
    echo "GranaryFS volume was not mounted read-only" >&2
    exit 1
fi
cat "$scratch/view/hello"
if touch "$scratch/view/write-probe" 2>/dev/null; then
    echo "Read-only GranaryFS volume allowed a write" >&2
    exit 1
fi
kill -TERM "$reader"
wait "$reader"
trap - EXIT
if mounted "$scratch/view"; then
    echo "GranaryFS volume is still mounted after shutdown" >&2
    exit 1
fi
'''
SAMPLE = b'Hello from Granary\n'


def run(*args, input=None):
    return subprocess.run(args, input=input, capture_output=True, check=True, timeout=30)


def tls_pin(directory):
    cert = directory / 'cert.pem'
    key = directory / 'key.pem'
    run('openssl', 'req', '-x509', '-sha384', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1',
        '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext',
        'subjectAltName=DNS:localhost,IP:127.0.0.1', '-out', str(cert), '-keyout', str(key))
    # The enclosing TemporaryDirectory is private on the host. The container's
    # numeric user must be able to read the disposable copies.
    cert.chmod(0o644)
    key.chmod(0o644)
    public = run('openssl', 'x509', '-in', str(cert), '-pubkey', '-noout').stdout
    spki = run('openssl', 'pkey', '-pubin', '-outform', 'der', input=public).stdout
    return 'sha256/' + base64.b64encode(hashlib.sha256(spki).digest()).decode('ascii')


def wait_for_listener(engine, name):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        logs = run(engine, 'logs', name)
        if b'"addr":"127.0.0.1:8443"' in logs.stderr + logs.stdout:
            return
        time.sleep(0.1)
    raise ValueError('granary-server did not announce its loopback listener')


def check_mount(engine, image, server, pin, root_key):
    name = f'{server}-fuse'
    run(engine, 'create', '--network', f'container:{server}', '--name', name,
        '--device', '/dev/fuse:/dev/fuse:rw', '--cap-drop', 'ALL',
        '--cap-add', 'SYS_ADMIN', '--user', '0:0', '--entrypoint', '/bin/sh',
        image, '-ec', READ_MOUNT, 'sh', ENDPOINT, pin, root_key)
    try:
        mounted = run(engine, 'start', '--attach', name).stdout
        code = run(engine, 'inspect', '--format', '{{.State.ExitCode}}', name).stdout.strip()
        if code != b'0' or mounted != SAMPLE:
            raise ValueError('FUSE demo did not read the published sample and unmount cleanly')
    finally:
        run(engine, 'rm', '--force', name)
    print('Mounted the read-only example volume and read hello:')
    print(mounted.decode('utf-8'), end='')
    print('Unmounted the volume cleanly.')


def check_server(engine, image, fuse):
    """Publish and read a signed sample through the image's server, then drain it."""
    with TemporaryDirectory(prefix='granary-container-smoke-') as temp:
        tls = Path(temp) / 'tls'
        tls.mkdir()
        tls.chmod(0o755)
        pin = tls_pin(tls)
        name = f'granary-container-smoke-{os.getpid()}-{Path(temp).name.rsplit("-", 1)[-1]}'
        created = False
        try:
            run(engine, 'create', '--network', 'none', '--name', name,
                '--entrypoint', '/usr/local/bin/granary-server',
                '-e', 'GRANARY_STORE=memory:',
                '-e', 'GRANARY_ALLOW_UNAUTHENTICATED_WRITES=true',
                '-e', 'GRANARY_LISTEN=127.0.0.1:8443', '-e', 'RUST_LOG=info',
                '-e', 'GRANARY_TLS_CERT=/run/granary-tls/cert.pem',
                '-e', 'GRANARY_TLS_KEY=/run/granary-tls/key.pem', image)
            created = True
            run(engine, 'cp', str(tls), f'{name}:/run/granary-tls')
            run(engine, 'start', name)
            wait_for_listener(engine, name)
            publication = run(engine, 'exec', name, 'sh', '-ec', PUBLISH, 'sh', ENDPOINT, pin)
            key = re.search(rb'^generated publishing key: (ed25519:[0-9a-f]{64})$',
                            publication.stdout + publication.stderr, re.MULTILINE)
            if key is None:
                raise ValueError('sample publish did not report its public key')
            root_key = key[1].decode('ascii')
            fetched = run(engine, 'exec', name, 'gran', 'cat', 'example', 'hello',
                          '--endpoint', ENDPOINT, '--pin', pin, '--root-key', root_key).stdout
            if fetched != SAMPLE:
                raise ValueError('readback did not match the published sample')
            if fuse:
                check_mount(engine, image, name, pin, root_key)
            run(engine, 'stop', '-t', '12', name)
            code = run(engine, 'inspect', '--format', '{{.State.ExitCode}}', name).stdout.strip()
            if code != b'0':
                raise ValueError(f'container server did not drain cleanly: {code!r}')
        finally:
            if created:
                run(engine, 'rm', '--force', name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('engine', choices=('docker', 'podman'))
    parser.add_argument('image')
    parser.add_argument('architecture', nargs='?', choices=('amd64', 'arm64'),
                        help='expected architecture (defaults to the host architecture)')
    parser.add_argument('--fuse', action='store_true',
                        help='demo a read-only mount using /dev/fuse and CAP_SYS_ADMIN')
    args = parser.parse_args()
    host = {'x86_64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64'}.get(platform.machine())
    architecture = args.architecture or host
    if architecture is None:
        raise ValueError(f'unsupported host architecture: {platform.machine()}')
    if host != architecture:
        raise ValueError(f'expected a native {architecture} test host, got {platform.machine()}')
    image_platform = run(args.engine, 'image', 'inspect', '--format',
                         '{{.Os}}/{{.Architecture}}', args.image).stdout.decode().strip()
    if image_platform != f'linux/{architecture}':
        raise ValueError(f'unexpected image platform: {image_platform}')
    output = run(args.engine, 'run', '--rm', '--network', 'none', args.image).stdout
    if b'blake3:' not in output or b'grains,' not in output:
        raise ValueError('bundled CLI example did not report its chunk table')
    check_server(args.engine, args.image, args.fuse)
    print(f'Container smoke passed on {image_platform}')


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.stderr.buffer.write(error.stderr or b'')
        sys.exit(str(error))
    except ValueError as error:
        sys.exit(str(error))
