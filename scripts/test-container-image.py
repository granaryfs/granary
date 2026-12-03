#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com>
# SPDX-License-Identifier: Apache-2.0

"""Run the bundled CLI and a signed publish/read on container loopback."""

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


def check_server(engine, image):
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
            fetched = run(engine, 'exec', name, 'gran', 'cat', 'example', 'hello',
                          '--endpoint', ENDPOINT, '--pin', pin,
                          '--root-key', 'ed25519:' + key[1].decode('ascii')).stdout
            if fetched != b'Hello from Granary\n':
                raise ValueError('readback did not match the published sample')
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
    parser.add_argument('architecture', choices=('amd64', 'arm64'))
    args = parser.parse_args()
    host = {'x86_64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64'}.get(platform.machine())
    if host != args.architecture:
        raise ValueError(f'expected a native {args.architecture} test host, got {platform.machine()}')
    image_platform = run(args.engine, 'image', 'inspect', '--format',
                         '{{.Os}}/{{.Architecture}}', args.image).stdout.decode().strip()
    if image_platform != f'linux/{args.architecture}':
        raise ValueError(f'unexpected image platform: {image_platform}')
    output = run(args.engine, 'run', '--rm', '--network', 'none', args.image).stdout
    if b'blake3:' not in output or b'grains,' not in output:
        raise ValueError('bundled CLI example did not report its chunk table')
    check_server(args.engine, args.image)
    print(f'Container smoke passed on {image_platform}')


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.stderr.buffer.write(error.stderr or b'')
        sys.exit(str(error))
    except ValueError as error:
        sys.exit(str(error))
