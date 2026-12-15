<!-- SPDX-FileCopyrightText: 2026 Adrian Ana <adrian@adrianana.com> -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Optional systemd deployment

The Linux 0.4 bundle includes a per-receipt view supervisor, an authorization
gateway unit, a sysusers file and a Caddy route snippet. Use a trusted
installation directory controlled by the administrator. The package is
installed and enabled separately from the core GranaryFS client and server.

## Install the units and identity

Extract the bundle into a private staging directory. From that directory,
install its files and create the unprivileged serving account.

```sh
sudo install -m 0755 bin/granary-artifact-admin bin/granary-artifact-gateway \
    bin/granary-artifact-view /usr/local/bin/
sudo install -m 0644 share/systemd/*.service /etc/systemd/system/
sudo install -D -m 0644 share/systemd/granary-artifact.conf /etc/sysusers.d/granary-artifact.conf
sudo systemd-sysusers /etc/sysusers.d/granary-artifact.conf
sudo systemctl daemon-reload
```

Install `gran` in `/usr/local/bin` or put its trusted absolute path in a unit
drop-in. Keep `/etc/granary/artifacts` and its `views` directory under
administrator control. Create `/var/lib/granary-artifacts/catalog` with
`receipts` and `selectors` children owned by the catalog operator. Give
the `granary-artifact` group read and traversal permissions. Use setgid
catalog subdirectories to retain that group on new receipts. The
authorization service sees this catalog read-only.

Put the gateway's credential policy at
`/etc/granary/artifacts/credentials.json` with owner `root`, group
`granary-artifact` and mode `0640`. Keep the raw client tokens with their
clients and store token digests in this policy.

## Configure each pinned release

Register the prevalidated receipt under the operator identity. Create
`/etc/granary/artifacts/views/RECEIPT_ID.json` under administrator control.
Configure the origin identifier, publisher key and TLS endpoint pin from
your trusted deployment configuration. Choose a small regular file from
the verified release and calculate its BLAKE3 digest with
`granary-artifact-view --digest-file /path/to/probe`.

```json
{
  "origin": "build-publisher",
  "publisher_key": "ed25519:<publisher-public-key>",
  "endpoint": "https://granary.example.org:9010",
  "tls_pin": "sha256/<TLS-SPKI-pin>",
  "probe": "nix-cache-info",
  "probe_digest": "blake3:<64 lowercase hexadecimal digits>"
}
```

The per-receipt service resolves the sequence and signed root from the
receipt. It compares the origin and publisher with the trusted configuration,
mounts with the trusted publisher key, and checks GranaryFS's reported signed
root and sequence. A bounded worker checks the private tree for regular files
and directories and reads the probe before the service publishes the
read-only serving bind. systemd completes startup when the supervisor reports
that the bind is ready.

```sh
sudo systemctl start granary-artifact-gateway.service
sudo systemctl start granary-artifact-view@RECEIPT_ID.service
```

## Connect Caddy and operate the service

Run a dedicated Caddy instance under the `granary-artifact` serving identity
with its own TLS configuration and state directories. Order it after the
authorization gateway with `Wants=granary-artifact-gateway.service` and
`After=granary-artifact-gateway.service`.

The bundle's Caddy snippets use the positional argument syntax introduced in
Caddy 2.7. Debian 13's Caddy 2.6.2 leaves the placeholder literal in a release
route, so the route fails to match. The Debian 13 amd64 pilot replay used Caddy
2.11.9. [Caddy import argument syntax](https://caddyserver.com/docs/caddyfile/directives/import#syntax)

Install the managed snippet from the unpacked bundle into an
administrator-controlled directory that the serving identity can traverse.
Import the installed file in the Caddy configuration and use it inside the TLS site.
Give the route the signed root from the same receipt.

```sh
sudo install -m 0644 share/Caddyfile.systemd-release /etc/granary/artifacts/
```

```caddyfile
import /etc/granary/artifacts/Caddyfile.systemd-release

https://artifacts.example.org {
    import artifact_systemd_release RECEIPT_ID blake3:<signed-root>
}
```

The supervisor publishes an invocation-specific bind only after verification.
After authorization, the gateway passes that exact path to Caddy. Startup
failure or shutdown leaves no serving path available for new requests.
The original mount and ownership records live in a supervisor-owned directory.
Run the view service in the system manager's mount namespace. Configure Caddy
to see mounts from that namespace, including views started after Caddy.
The gateway can use its own service sandbox because it authorizes requests
through the catalog, readiness records and its socket.

A normal stop withdraws the serving bind before the supervisor stops
`gran`. In-flight reads of that release can be interrupted. Each release
has its own unit, so another release can continue serving. After a failure,
systemd runs cleanup for the mount identities owned by that invocation.
Restart the failed view explicitly to verify its signed root and probe
again. The gateway has its own automatic restart policy and socket
directory.

[systemd service readiness and shutdown](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html)
· [systemd process termination](https://www.freedesktop.org/software/systemd/man/latest/systemd.kill.html)

## Run the installation lab

Boot a disposable Linux test container with systemd as PID 1, loopback,
mount privileges, `/dev/fuse`, Python 3, OpenSSL, curl
and the usual Linux mount utilities. Supply a local 0.4 bundle and trusted
binaries with the container's architecture and userspace compatibility.
The lab installs the files in the test container, starts local MinIO and
GranaryFS, and exercises the actual service manager.

```sh
python3 scripts/artifact-systemd-lab.py \
    --bundle /binaries/artifact-add-on-0.4.0-arm64.tar.gz \
    --gran /binaries/gran --granary-server /binaries/granary-server \
    --minio /binaries/minio --caddy /binaries/caddy --results /output/systemd
```
