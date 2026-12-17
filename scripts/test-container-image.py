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
# Mount-table probes for READ_MOUNT. A table that cannot be read, reads
# empty, or has a line that is not a mountinfo row stops the script, and so
# does a scan that fails: treating any of these as "not mounted" would pass
# the shutdown check without looking. Only a scan that read every row and
# found no match answers "not mounted".
MOUNT_PROBE = r'''
mount_table() {
    if ! table=$(cat "$mountinfo") || test -z "$table"; then
        echo "Could not read the mount table $mountinfo" >&2
        exit 1
    fi
}

# scan_mounts VIEW fuse|ro: 0 when VIEW is listed as a FUSE mount (fuse) or
# with the ro option (ro), 1 when every row parsed and none matched.
scan_mounts() {
    mount_table
    scan=0
    printf '%s\n' "$table" | awk -v view="$1" -v want="$2" '{
        sep = 0
        for (i = 7; i <= NF; i++) if ($i == "-") { sep = i; break }
        if ($5 !~ /^\// || sep == 0 || NF < sep + 2) { bad = 1; exit }
        if ($5 == view && (want == "ro" ? $6 ~ /^ro(,|$)/ : $(sep + 1) ~ /^fuse/)) found = 1
    } END {
        if (bad) exit 3
        exit !found
    }' || scan=$?
    case $scan in
        0|1) return "$scan" ;;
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
    run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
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
            key = re.search(rb'^generated publishing key: ([0-9a-f]{64})$',
                            publication.stdout + publication.stderr, re.MULTILINE)
            if key is None:
                raise ValueError('sample publish did not report its public key')
            root_key = 'ed25519:' + key[1].decode('ascii')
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
